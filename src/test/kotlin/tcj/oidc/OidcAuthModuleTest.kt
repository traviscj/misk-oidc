package tcj.oidc

import com.google.inject.Module
import javax.inject.Inject
import misk.MiskCaller
import misk.MiskTestingServiceModule
import misk.inject.KAbstractModule
import misk.scope.ActionScoped
import misk.security.authz.Authenticated
import misk.testing.MiskTest
import misk.testing.MiskTestModule
import misk.web.Get
import misk.web.ResponseContentType
import misk.web.WebActionModule
import misk.web.WebServerTestingModule
import misk.web.actions.WebAction
import misk.web.jetty.JettyService
import misk.web.mediatype.MediaTypes
import okhttp3.OkHttpClient
import okhttp3.Request
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test

class AdminOnlyAction @Inject constructor(private val caller: @JvmSuppressWildcards ActionScoped<MiskCaller?>) : WebAction {
  @Get("/admin") @Authenticated(capabilities = ["kv-admins"]) @ResponseContentType(MediaTypes.TEXT_PLAIN_UTF8)
  fun get(): String = "hello ${caller.get()?.user}"
}

/** [OidcAuthModule] in a real misk server: nothing but the module and one `@Authenticated` action. */
@MiskTest(startService = true)
class OidcAuthModuleTest {
  @MiskTestModule val module: Module = object : KAbstractModule() {
    override fun configure() {
      install(MiskTestingServiceModule())
      install(WebServerTestingModule())
      install(OidcAuthModule(OidcAuthConfig(issuer = FakeIdp.issuer, audiences = listOf("kv"))))
      install(WebActionModule.create<AdminOnlyAction>())
    }
  }

  @Inject lateinit var jetty: JettyService
  @Inject lateinit var clock: misk.time.FakeClock
  private val http = OkHttpClient()

  @BeforeEach
  fun setUp() {
    clock.setNow(java.time.Instant.parse("2026-11-11T12:00:00Z"))
  }

  private fun token(username: String, groups: List<String>, aud: String = "kv") = FakeIdp.token(
    mapOf("iss" to FakeIdp.issuer, "aud" to aud, "sub" to "u-$username", "exp" to clock.instant().epochSecond + 600, "preferred_username" to username, "groups" to groups),
  )

  private fun get(bearer: String?): Pair<Int, String> {
    val req = Request.Builder().url(jetty.httpServerUrl.resolve("/admin")!!)
    bearer?.let { req.header("Authorization", "Bearer $it") }
    return http.newCall(req.build()).execute().use { it.code to it.body.string() }
  }

  @Test
  fun `groups are capabilities and the annotation is enforced`() {
    assertThat(get(null).first).describedAs("no token").isEqualTo(401)
    assertThat(get("garbage").first).describedAs("not a token").isEqualTo(401)
    assertThat(get(token("alice", listOf("kv-admins"), aud = "other-client")).first).describedAs("another client's token").isEqualTo(401)
    assertThat(get(token("bob", listOf("eng"))).first).describedAs("authenticated, wrong group").isEqualTo(403)
    assertThat(get(token("alice", listOf("eng", "kv-admins")))).isEqualTo(200 to "hello alice")
  }
}
