package tcj.oidc

import java.time.Clock
import java.time.Instant
import org.assertj.core.api.Assertions.assertThat
import org.assertj.core.api.Assertions.assertThatThrownBy
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable

class OidcAuthTest {
  private val clock = MutableClock(Instant.parse("2026-11-11T12:00:00Z"))
  private val config = OidcAuthConfig(issuer = FakeIdp.issuer, audiences = listOf("tlc"))
  private lateinit var verifier: OidcVerifier

  @BeforeEach
  fun setUp() {
    FakeIdp.userinfo.clear()
    verifier = OidcVerifier(config, clock)
  }

  private fun claims(vararg extra: Pair<String, Any?>): Map<String, Any?> =
    mapOf("iss" to FakeIdp.issuer, "aud" to "tlc", "sub" to "u-alice", "exp" to clock.now.epochSecond + 3600, "preferred_username" to "alice", "groups" to listOf("eng", "tlc-admins")) + extra

  @Test
  fun `a token signed by the issuer for our audience is the caller it names`() {
    val id = verifier.verify(FakeIdp.token(claims()))!!
    assertThat(id.subject).isEqualTo("u-alice")
    assertThat(id.username).isEqualTo("alice")
    assertThat(id.groups).containsExactly("eng", "tlc-admins")
    // aud may also be a list
    assertThat(verifier.verify(FakeIdp.token(claims("aud" to listOf("other", "tlc"))))).isNotNull()
  }

  @Test
  fun `anything else is nobody`() {
    assertThat(verifier.verify("not-a-jwt")).isNull()
    assertThat(verifier.verify(FakeIdp.token(claims("aud" to "some-other-client")))).describedAs("wrong audience").isNull()
    assertThat(verifier.verify(FakeIdp.token(claims("iss" to "https://evil.example")))).describedAs("wrong issuer").isNull()
    assertThat(verifier.verify(FakeIdp.token(claims("exp" to clock.now.epochSecond - 3600)))).describedAs("expired").isNull()
    assertThat(verifier.verify(FakeIdp.token(claims("nbf" to clock.now.epochSecond + 3600)))).describedAs("not yet valid").isNull()
    assertThat(verifier.verify(FakeIdp.token(claims() - "exp"))).describedAs("no exp").isNull()
    assertThat(verifier.verify(FakeIdp.token(claims() - "sub"))).describedAs("no sub").isNull()
    assertThat(verifier.verify(FakeIdp.token(claims(), signWith = FakeIdp.newKey()))).describedAs("right kid, someone else's key").isNull()
    assertThat(verifier.verify(FakeIdp.token(claims(), alg = "none"))).describedAs("alg none").isNull()
    assertThat(verifier.verify(FakeIdp.token(claims(), alg = "HS256"))).describedAs("alg HS256").isNull()

    // A good signature over a different payload.
    val good = FakeIdp.token(claims()).split('.')
    val forged = FakeIdp.token(claims("preferred_username" to "root")).split('.')
    assertThat(verifier.verify("${good[0]}.${forged[1]}.${good[2]}")).describedAs("payload swapped").isNull()
    // Unsigned: header.payload. with an empty signature.
    assertThat(verifier.verify("${good[0]}.${good[1]}.")).describedAs("empty signature").isNull()
  }

  @Test
  fun `expiry is checked against the clock, including for cached identities`() {
    val token = FakeIdp.token(claims("exp" to clock.now.epochSecond + 120))
    assertThat(verifier.verify(token)).isNotNull()
    clock.now = clock.now.plusSeconds(100)
    assertThat(verifier.verify(token)).isNotNull()
    clock.now = clock.now.plusSeconds(100) // past exp + 60s skew
    assertThat(verifier.verify(token)).isNull()
  }

  @Test
  fun `an access token carrying only sub is resolved through userinfo`() {
    val bare = claims() - "preferred_username" - "groups"
    // Userinfo has nothing for this subject (as for an ID token): verified, but nameless.
    val nameless = verifier.verify(FakeIdp.token(bare + ("jti" to "1")))!!
    assertThat(nameless.username).isNull()
    assertThat(nameless.groups).isEmpty()

    FakeIdp.userinfo["u-alice"] = mapOf("preferred_username" to "alice", "groups" to listOf("eng"))
    val id = verifier.verify(FakeIdp.token(bare + ("jti" to "2")))!!
    assertThat(id.username).isEqualTo("alice")
    assertThat(id.groups).containsExactly("eng")
  }

  @Test
  fun `key rotation is picked up, but an unknown kid cannot force a JWKS fetch per request`() {
    assertThat(verifier.verify(FakeIdp.token(claims()))).isNotNull()
    val fetches = FakeIdp.jwksFetches.get()

    FakeIdp.rotate("k-${System.nanoTime()}")
    val rotated = FakeIdp.token(claims())
    assertThat(verifier.verify(rotated)).describedAs("inside the refresh floor: old keys still cached").isNull()
    repeat(5) { verifier.verify(FakeIdp.token(claims("jti" to it), kid = "made-up-$it")) }
    assertThat(FakeIdp.jwksFetches.get()).isEqualTo(fetches)

    clock.now = clock.now.plusSeconds(61)
    assertThat(verifier.verify(rotated)).isNotNull()
    assertThat(FakeIdp.jwksFetches.get()).isEqualTo(fetches + 1)
  }

  @Test
  fun `tokens are found in the configured headers`() {
    val token = FakeIdp.token(claims())
    fun auth(vararg h: Pair<String, String>) = verifier.authenticate { name -> h.toMap()[name] }
    assertThat(auth("Authorization" to "Bearer $token")?.username).isEqualTo("alice")
    assertThat(auth("Authorization" to "bearer $token")?.username).isEqualTo("alice")
    assertThat(auth("X-Auth-Request-Access-Token" to token)?.username).isEqualTo("alice")
    assertThat(auth("Authorization" to "Basic dXNlcjpwdw==", "X-Forwarded-Access-Token" to token)?.username).isEqualTo("alice")
    assertThat(auth("Authorization" to token)).describedAs("Authorization without Bearer").isNull()
    assertThat(auth("X-Some-Other-Header" to token)).isNull()
    assertThat(auth()).isNull()
  }

  /**
   * Against a real issuer: `OIDC_LIVE_ISSUER=https://id.example.net ./gradlew test --tests '*OidcAuthTest*'`.
   * Add OIDC_LIVE_AUDIENCE (client id) and OIDC_LIVE_TOKEN to also verify a real token and print who it is.
   */
  @Test
  @EnabledIfEnvironmentVariable(named = "OIDC_LIVE_ISSUER", matches = ".+")
  fun `live issuer serves discovery and a usable JWKS`() {
    val live = OidcVerifier(
      OidcAuthConfig(issuer = System.getenv("OIDC_LIVE_ISSUER"), audiences = listOf(System.getenv("OIDC_LIVE_AUDIENCE") ?: "unset")),
      Clock.systemUTC(),
    )
    val kids = live.signingKeyIds()
    println("live issuer signing keys: $kids")
    assertThat(kids).isNotEmpty()
    System.getenv("OIDC_LIVE_TOKEN")?.takeIf { it.isNotBlank() }?.let { token ->
      val id = live.verify(token)
      println("live token: sub=${id?.subject} username=${id?.username} groups=${id?.groups} aud=${id?.audiences}")
      assertThat(id).isNotNull()
    }
  }

  @Test
  fun `an empty audience list is a configuration error, not accept-everything`() {
    assertThatThrownBy { OidcVerifier(config.copy(audiences = listOf()), clock) }.isInstanceOf(IllegalArgumentException::class.java)
  }
}
