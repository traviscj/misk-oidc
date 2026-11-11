package tcj.oidc

import com.squareup.moshi.Moshi
import com.sun.net.httpserver.HttpExchange
import com.sun.net.httpserver.HttpServer
import java.net.InetSocketAddress
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.interfaces.RSAPublicKey
import java.time.Clock
import java.time.Instant
import java.time.ZoneId
import java.time.ZoneOffset
import java.util.Base64
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicInteger

/** A just-enough OIDC issuer: discovery, JWKS, userinfo, and a way to mint tokens it will vouch for. */
object FakeIdp {
  private val json = Moshi.Builder().build().adapter(Any::class.java)
  private val b64 = Base64.getUrlEncoder().withoutPadding()
  val server: HttpServer = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
  val issuer get() = "http://127.0.0.1:${server.address.port}"

  @Volatile var kid = "k1"
  @Volatile var key: KeyPair = newKey()
  /** sub -> claims the userinfo endpoint answers with. A sub that is absent gets a 401, like an ID token would. */
  val userinfo = ConcurrentHashMap<String, Map<String, Any?>>()
  val jwksFetches = AtomicInteger()

  fun newKey(): KeyPair = KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair()

  fun rotate(newKid: String) {
    key = newKey()
    kid = newKid
  }

  fun token(claims: Map<String, Any?>, signWith: KeyPair = key, kid: String? = this.kid, alg: String = "RS256"): String {
    val header = b64.encodeToString(json.toJson(mapOf("alg" to alg, "typ" to "JWT", "kid" to kid)).toByteArray())
    val payload = b64.encodeToString(json.toJson(claims).toByteArray())
    val sig = Signature.getInstance("SHA256withRSA").run {
      initSign(signWith.private)
      update("$header.$payload".toByteArray())
      sign()
    }
    return "$header.$payload.${b64.encodeToString(sig)}"
  }

  init {
    fun reply(ex: HttpExchange, code: Int, body: Any?) {
      val b = json.toJson(body).toByteArray()
      ex.responseHeaders.add("Content-Type", "application/json")
      ex.sendResponseHeaders(code, b.size.toLong())
      ex.responseBody.use { it.write(b) }
    }
    server.createContext("/.well-known/openid-configuration") { ex ->
      reply(ex, 200, mapOf("issuer" to issuer, "jwks_uri" to "$issuer/jwks", "userinfo_endpoint" to "$issuer/userinfo"))
    }
    server.createContext("/jwks") { ex ->
      jwksFetches.incrementAndGet()
      val pub = key.public as RSAPublicKey
      fun enc(n: java.math.BigInteger) = b64.encodeToString(n.toByteArray().dropWhile { it == 0.toByte() }.toByteArray())
      reply(ex, 200, mapOf("keys" to listOf(mapOf("kty" to "RSA", "use" to "sig", "alg" to "RS256", "kid" to kid, "n" to enc(pub.modulus), "e" to enc(pub.publicExponent)))))
    }
    server.createContext("/userinfo") { ex ->
      val token = ex.requestHeaders.getFirst("Authorization")?.removePrefix("Bearer ")
      @Suppress("UNCHECKED_CAST")
      val sub = token?.split('.')?.getOrNull(1)?.let { (json.fromJson(String(Base64.getUrlDecoder().decode(it))) as Map<String, Any?>)["sub"] as? String }
      val claims = sub?.let(userinfo::get)
      if (claims == null) reply(ex, 401, mapOf("error" to "invalid_token")) else reply(ex, 200, claims + ("sub" to sub))
    }
    server.start()
  }
}

class MutableClock(@Volatile var now: Instant) : Clock() {
  override fun instant(): Instant = now
  override fun getZone(): ZoneId = ZoneOffset.UTC
  override fun withZone(zone: ZoneId?): Clock = this
}
