package tcj.oidc

import com.google.inject.Provides
import com.squareup.moshi.Moshi
import java.math.BigInteger
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.PublicKey
import java.security.Signature
import java.security.spec.RSAPublicKeySpec
import java.time.Clock
import java.time.Duration
import java.util.Base64
import java.util.concurrent.ConcurrentHashMap
import javax.inject.Inject
import javax.inject.Singleton
import misk.MiskCaller
import misk.inject.KAbstractModule
import misk.logging.getLogger
import misk.scope.ActionScoped
import misk.security.authz.AccessControlModule
import misk.security.authz.MiskCallerAuthenticator
import misk.web.HttpCall

/**
 * Bearer-JWT authentication against an OIDC issuer (written for Pocket ID; nothing here is specific
 * to it). Self-contained: this file has no dependency on the rest of the service, so it can be
 * lifted into another misk app as-is.
 *
 * Tokens are verified locally: signature against the issuer's JWKS, then `iss`, `aud`, `exp`,
 * `nbf`. Nothing the caller sends is trusted without that, so unlike header-trusting setups it does
 * not matter whether a proxy strips client-supplied headers.
 */
data class OidcAuthConfig(
  /** e.g. https://id.example.net — must equal the `iss` claim and the discovery document's issuer. */
  val issuer: String,
  /** Accepted `aud` values, i.e. the OIDC client ids whose tokens this service honours. Required. */
  val audiences: List<String>,
  /**
   * Where to look for the token, first hit wins. `Authorization` must be `Bearer <jwt>`; the others
   * may carry the bare token (oauth2-proxy's `--pass-access-token` / `--set-xauthrequest`).
   */
  val token_headers: List<String> = listOf("Authorization", "X-Auth-Request-Access-Token", "X-Forwarded-Access-Token"),
  val user_claim: String = "preferred_username",
  val groups_claim: String = "groups",
  /**
   * Access tokens often carry only `sub`. When [user_claim] is missing from a verified token, ask
   * the issuer's userinfo endpoint (which only answers for access tokens) and use its claims.
   */
  val userinfo_fallback: Boolean = true,
  val clock_skew_seconds: Long = 60,
  /** A verified identity is reused for at most this long (and never past the token's `exp`). */
  val cache_seconds: Long = 300,
  /** Floor between JWKS fetches, so tokens with made-up `kid`s can't make us hammer the issuer. */
  val jwks_min_refresh_seconds: Long = 60,
)

data class OidcIdentity(
  val subject: String,
  val username: String?,
  val groups: List<String>,
  val audiences: List<String>,
  val expiresAtEpochSecond: Long,
  val claims: Map<String, Any?>,
)

class OidcVerifier(
  private val config: OidcAuthConfig,
  private val clock: Clock,
  private val http: HttpClient = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build(),
) {
  private class Discovery(val jwksUri: String, val userinfoEndpoint: String?)
  private class Keys(val byKid: Map<String?, PublicKey>, val fetchedAtMs: Long)
  private class Cached(val identity: OidcIdentity, val untilEpochSecond: Long)

  private val issuer = config.issuer.trimEnd('/')
  private val json = Moshi.Builder().build().adapter(Any::class.java)
  private val cache = ConcurrentHashMap<String, Cached>()
  @Volatile private var discovery: Discovery? = null
  @Volatile private var keys: Keys? = null

  init {
    require(config.audiences.isNotEmpty()) { "oidc.audiences must list at least one client id; an empty list would accept any client's tokens" }
  }

  /** The identity behind the first token found in [OidcAuthConfig.token_headers], or null. */
  fun authenticate(header: (String) -> String?): OidcIdentity? {
    for (name in config.token_headers) {
      val raw = header(name)?.trim()?.takeIf { it.isNotEmpty() } ?: continue
      val token = when {
        raw.startsWith("Bearer ", ignoreCase = true) -> raw.substring(7).trim()
        name.equals("Authorization", ignoreCase = true) -> continue // Basic etc.
        else -> raw
      }
      return verify(token)
    }
    return null
  }

  /** null for anything that is not a currently valid token from [OidcAuthConfig.issuer] for one of our audiences. */
  fun verify(token: String): OidcIdentity? {
    val now = clock.instant().epochSecond
    val cacheKey = sha256(token)
    cache[cacheKey]?.let { if (now < it.untilEpochSecond) return it.identity else cache.remove(cacheKey) }
    val identity = try {
      verifyUncached(token, now)
    } catch (e: Exception) {
      logger.warn { "OIDC token verification failed: ${e.javaClass.simpleName}: ${e.message}" }
      null
    } ?: return null
    if (cache.size >= MAX_CACHE) cache.clear()
    cache[cacheKey] = Cached(identity, minOf(identity.expiresAtEpochSecond, now + config.cache_seconds))
    return identity
  }

  private fun verifyUncached(token: String, now: Long): OidcIdentity? {
    val parts = token.split('.')
    if (parts.size != 3) return null
    val header = parseObject(String(b64(parts[0]))) ?: return null
    // Asymmetric RSA only. In particular never `none`, and never HS*, where the "secret" would be our public key.
    val jca = ALGS[header["alg"]] ?: return reject("unsupported alg ${header["alg"]}")
    val key = keyFor(header["kid"] as? String) ?: return reject("no JWKS key for kid ${header["kid"]}")
    val ok = Signature.getInstance(jca).run {
      initVerify(key)
      update("${parts[0]}.${parts[1]}".toByteArray(Charsets.US_ASCII))
      verify(b64(parts[2]))
    }
    if (!ok) return reject("bad signature")

    val claims = parseObject(String(b64(parts[1]))) ?: return null
    if ((claims["iss"] as? String)?.trimEnd('/') != issuer) return reject("iss ${claims["iss"]}")
    val exp = (claims["exp"] as? Number)?.toLong() ?: return reject("no exp")
    if (now >= exp + config.clock_skew_seconds) return reject("expired")
    (claims["nbf"] as? Number)?.toLong()?.let { if (now + config.clock_skew_seconds < it) return reject("not yet valid") }
    val aud = when (val a = claims["aud"]) {
      is String -> listOf(a)
      is List<*> -> a.map { it.toString() }
      else -> listOf()
    }
    if (aud.none { it in config.audiences }) return reject("aud $aud")
    val sub = (claims["sub"] as? String)?.takeIf { it.isNotEmpty() } ?: return reject("no sub")

    var effective = claims
    if (claims[config.user_claim] == null && config.userinfo_fallback) {
      val info = userinfo(token)
      // A userinfo answer for a different subject would be a confused deputy; ignore it.
      if (info != null && info["sub"] == sub) effective = info + claims
    }
    return OidcIdentity(
      subject = sub,
      username = effective[config.user_claim] as? String,
      groups = (effective[config.groups_claim] as? List<*>).orEmpty().map { it.toString() },
      audiences = aud,
      expiresAtEpochSecond = exp,
      claims = effective,
    )
  }

  /** Fetches discovery + JWKS now and returns the signing key ids. For startup checks and diagnostics; throws if the issuer is unusable. */
  fun signingKeyIds(): Set<String?> = synchronized(this) { fetchKeys().also { keys = it }.byKid.keys }

  private fun reject(why: String): OidcIdentity? {
    logger.info { "OIDC token rejected: $why" }
    return null
  }

  private fun keyFor(kid: String?): PublicKey? {
    fun pick(k: Keys) = k.byKid[kid] ?: if (kid == null && k.byKid.size == 1) k.byKid.values.single() else null
    keys?.let { k -> pick(k)?.let { return it } }
    synchronized(this) {
      val k = keys
      // Unknown kid: the issuer may have rotated keys, so refetch — but not more often than the floor.
      if (k == null || clock.millis() - k.fetchedAtMs >= config.jwks_min_refresh_seconds * 1000) keys = fetchKeys()
      return keys?.let(::pick)
    }
  }

  private fun fetchKeys(): Keys {
    val doc = parseObject(get(discover().jwksUri, null)) ?: error("JWKS is not a JSON object")
    val rsa = KeyFactory.getInstance("RSA")
    val byKid = HashMap<String?, PublicKey>()
    for (k in (doc["keys"] as? List<*>).orEmpty()) {
      val jwk = k as? Map<*, *> ?: continue
      if (jwk["kty"] != "RSA" || (jwk["use"] ?: "sig") != "sig") continue
      val n = jwk["n"] as? String ?: continue
      val e = jwk["e"] as? String ?: continue
      byKid[jwk["kid"] as? String] = rsa.generatePublic(RSAPublicKeySpec(BigInteger(1, b64(n)), BigInteger(1, b64(e))))
    }
    return Keys(byKid, clock.millis())
  }

  private fun discover(): Discovery {
    discovery?.let { return it }
    val doc = parseObject(get("$issuer/.well-known/openid-configuration", null)) ?: error("OIDC discovery is not a JSON object")
    check((doc["issuer"] as? String)?.trimEnd('/') == issuer) { "discovery issuer ${doc["issuer"]} != configured $issuer" }
    return Discovery(
      jwksUri = doc["jwks_uri"] as? String ?: error("OIDC discovery has no jwks_uri"),
      userinfoEndpoint = doc["userinfo_endpoint"] as? String,
    ).also { discovery = it }
  }

  private fun userinfo(token: String): Map<String, Any?>? = try {
    discover().userinfoEndpoint?.let { parseObject(get(it, token)) }
  } catch (e: Exception) {
    null // an ID token, or the issuer is unreachable: fall through with the token's own claims
  }

  private fun get(url: String, bearer: String?): String {
    val req = HttpRequest.newBuilder(URI(url)).timeout(Duration.ofSeconds(10)).header("Accept", "application/json")
    bearer?.let { req.header("Authorization", "Bearer $it") }
    val res = http.send(req.GET().build(), HttpResponse.BodyHandlers.ofString())
    check(res.statusCode() == 200) { "GET $url -> ${res.statusCode()}" }
    return res.body()
  }

  @Suppress("UNCHECKED_CAST")
  private fun parseObject(s: String): Map<String, Any?>? = json.fromJson(s) as? Map<String, Any?>

  companion object {
    private val logger = getLogger<OidcVerifier>()
    private const val MAX_CACHE = 10_000
    private val ALGS = mapOf("RS256" to "SHA256withRSA", "RS384" to "SHA384withRSA", "RS512" to "SHA512withRSA")
    private fun b64(s: String): ByteArray = Base64.getUrlDecoder().decode(s)
    private fun sha256(s: String): String =
      Base64.getEncoder().encodeToString(MessageDigest.getInstance("SHA-256").digest(s.toByteArray()))
  }
}

/**
 * The direct mapping onto misk's model: user = [OidcAuthConfig.user_claim] (falling back to `sub`),
 * capabilities = the token's groups. So `@Authenticated(capabilities = ["kv-admins"])` admits
 * members of the issuer's `kv-admins` group.
 */
class OidcCallerAuthenticator @Inject constructor(
  private val httpCall: @JvmSuppressWildcards ActionScoped<HttpCall>,
  private val verifier: OidcVerifier,
) : MiskCallerAuthenticator {
  override fun getAuthenticatedCaller(): MiskCaller? {
    val headers = httpCall.get().requestHeaders
    val id = verifier.authenticate { headers[it] } ?: return null
    return MiskCaller(user = id.username ?: id.subject, capabilities = id.groups.toSet())
  }
}

/**
 * Everything a misk app needs for OIDC-backed `@Authenticated`: the AccessInterceptor (without
 * which the annotation is not enforced at all) plus [OidcCallerAuthenticator].
 */
class OidcAuthModule(private val config: OidcAuthConfig) : KAbstractModule() {
  override fun configure() {
    install(AccessControlModule())
    multibind<MiskCallerAuthenticator>().to<OidcCallerAuthenticator>()
  }

  @Provides @Singleton
  fun verifier(clock: Clock): OidcVerifier = OidcVerifier(config, clock)
}
