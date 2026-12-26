package fedtrust

import java.time.Instant

import fedtrust.entity.EntityStatement
import fedtrust.jwk.JwkSet
import fedtrust.types.{*, given}
import io.github.iltotore.iron.autoRefine
import io.circe.parser.decode
import io.circe.syntax.*
import munit.FunSuite

class EntityStatementCodecSuite extends FunSuite {

  private val issuedAt = Instant.ofEpochSecond(1700000000L)

  private val statement = EntityStatement(
    iss = ("https://ta.example.org": EntityId),
    sub = ("https://op.example.com": EntityId),
    iat = issuedAt,
    exp = issuedAt.plusSeconds(3600),
    jwks = JwkSet.empty,
    authorityHints = Some(List(("https://intermediate.example.org": EntityId)))
  )

  test("claims use the names the specification defines") {
    val json = statement.asJson

    assert(json.hcursor.downField("authority_hints").succeeded)
    assertEquals(json.hcursor.get[Long]("iat"), Right(issuedAt.getEpochSecond))
  }

  test("statements round trip") {
    assertEquals(decode[EntityStatement](statement.asJson.noSpaces), Right(statement))
  }

  test("iss == sub marks an entity configuration") {
    assert(!statement.isEntityConfiguration)
    assert(statement.copy(sub = statement.iss).isEntityConfiguration)
  }

  test("entity identifiers must be https with no query or fragment") {
    assert(EntityId("https://op.example.com/tenant/a").isRight)
    assert(EntityId("http://op.example.com").isLeft)
    assert(EntityId("https://op.example.com?x=1").isLeft)
    assert(EntityId("https://op.example.com#f").isLeft)
  }

  test("the well-known path is appended to the identifier (section 9)") {
    // The spec's own example, and the one Authlete's guide gives: an
    // identifier with a path keeps it, and the segment goes on the end.
    assertEquals(
      ("https://rp.example.com/123": EntityId).wellKnownUri,
      "https://rp.example.com/123/.well-known/openid-federation"
    )
    assertEquals(
      ("https://entity.example": EntityId).wellKnownUri,
      "https://entity.example/.well-known/openid-federation"
    )
  }

  test("a trailing slash is removed before appending (section 9)") {
    assertEquals(
      ("https://entity.example/": EntityId).wellKnownUri,
      "https://entity.example/.well-known/openid-federation"
    )
    assertEquals(
      ("https://op.example.com/tenant/a/": EntityId).wellKnownUri,
      "https://op.example.com/tenant/a/.well-known/openid-federation"
    )
  }

  test("an identifier with a port keeps it") {
    assertEquals(
      ("https://op.example.com:8443/tenant": EntityId).wellKnownUri,
      "https://op.example.com:8443/tenant/.well-known/openid-federation"
    )
  }
}
