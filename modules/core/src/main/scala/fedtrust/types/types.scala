package fedtrust

import scala.compiletime.constValue
import scala.util.matching.Regex

import io.circe.{Decoder, Encoder, Json, JsonObject, KeyDecoder, KeyEncoder}
import io.github.iltotore.iron.*
import io.github.iltotore.iron.constraint.all.*

/** The vocabulary the rest of the library is written in.
  *
  * Everything here is an iron refinement, so a constraint the specification
  * states in prose is checked once — at the boundary where a value is written
  * as a literal or decoded from JSON — instead of at every use site.
  *
  * Each type is an iron `RefinedSubtype`: a distinct type that is still a
  * subtype of the value it refines, so an `EntityId` can be passed wherever a
  * `String` is wanted, but two refinements of `String` can never be mixed up,
  * whatever their constraints say. Codecs, ordering and extensions live in the
  * companion of each type, which puts them in implicit scope: naming the type
  * is enough, and no `given` import is needed for them.
  *
  * Building a value:
  *   - a literal: `EntityId("https://ta.example.org")`, checked while compiling;
  *   - a value known only at run time: `EntityId.either(raw)`;
  *   - a value already checked by other means: `EntityId.assume(raw)`.
  */
object types {

  // Metadata documents and policy operator values are circe JSON, and
  // comparing them structurally is the whole basis of the policy engine —
  // subset_of intersects, one_of tests membership, value demands equality. Both
  // have sound structural equals, so strictEquality gets told once here rather
  // than in every operator. These are the only givens that still need
  // `import fedtrust.types.given`.
  given CanEqual[Json, Json]             = CanEqual.derived
  given CanEqual[JsonObject, JsonObject] = CanEqual.derived

  // ---------------------------------------------------------------- entity id

  type EntityIdPattern = "https://[^/?#]+(/[^?#]*)?"

  type EntityIdMessage =
    "entity identifier must be an https URL with a host and no query or fragment"

  /** An Entity Identifier: an https URL with a host, and no query or fragment
    * component (OpenID Federation 1.0, section 1.2).
    *
    * Expressed as a regex rather than by parsing, because iron can evaluate a
    * regex at compile time: an identifier written as a literal anywhere in this
    * build — every fixture, every constant — is validated by the compiler, and
    * a bad one is a compile error rather than a test failure.
    */
  type EntityIdentifier = DescribedAs[Match[EntityIdPattern], EntityIdMessage]

  type EntityId = EntityId.T

  /** The run-time check is passed in explicitly. The one iron derives for a
    * `Match` wrapped in `DescribedAs` falls back to `String.matches`, which
    * compiles the regex again on every call; this one compiles it once, from
    * the same pattern the compile-time check uses.
    */
  object EntityId
      extends RefinedSubtype[String, EntityIdentifier](using
        RuntimeConstraint[String, EntityIdentifier](
          Regex(constValue[EntityIdPattern]).matches,
          constValue[EntityIdMessage]
        )
      ) {

    extension (id: EntityId) {

      /** The entity's configuration endpoint (spec section 9): the identifier
        * with `/.well-known/openid-federation` appended, after removing any
        * trailing `/`. So `https://rp.example.com/123` publishes at
        * `https://rp.example.com/123/.well-known/openid-federation`.
        *
        * Appended, not inserted after the host as RFC 8414 does for OAuth
        * server metadata. The two conventions agree for an identifier with no
        * path and diverge as soon as there is one, so getting this wrong only
        * shows up against multi-tenant deployments.
        */
      def wellKnownUri: String =
        id.stripSuffix("/") + "/.well-known/openid-federation"
    }

    given Encoder[EntityId]  = Encoder.encodeString.contramap(identity)
    given Decoder[EntityId]  = Decoder.decodeString.emap(either)
    given Ordering[EntityId] = Ordering.String.on(identity)
  }

  // -------------------------------------------------------------- entity type

  /** An entity type identifier, used as the key of the `metadata` and
    * `metadata_policy` claims (section 5.1).
    *
    * Only constrained to be non-blank: the specification lets a federation
    * define its own entity types, so unknown ones have to survive a round trip
    * rather than be rejected.
    */
  type EntityTypeIdentifier =
    DescribedAs[Not[Blank], "entity type identifier must not be blank"]

  type EntityType = EntityType.T

  object EntityType extends RefinedSubtype[String, EntityTypeIdentifier] {
    val FederationEntity: EntityType         = EntityType("federation_entity")
    val OpenIdRelyingParty: EntityType       = EntityType("openid_relying_party")
    val OpenIdProvider: EntityType           = EntityType("openid_provider")
    val OAuthAuthorizationServer: EntityType = EntityType("oauth_authorization_server")
    val OAuthClient: EntityType              = EntityType("oauth_client")
    val OAuthResource: EntityType            = EntityType("oauth_resource")

    given Encoder[EntityType]    = Encoder.encodeString.contramap(identity)
    given Decoder[EntityType]    = Decoder.decodeString.emap(either)
    given KeyEncoder[EntityType] = KeyEncoder.encodeKeyString.contramap(identity)
    given KeyDecoder[EntityType] = KeyDecoder.instance(option)
  }

  /** The entity types this specification names, as a closed set.
    *
    * A view over [[EntityType]] rather than a replacement for it. The
    * identifier itself stays an open string because section 5.1 permits
    * federations to define their own, and one arriving in a signed statement
    * must survive resolution whether or not this build knows it. What the enum
    * adds is exhaustive matching and iteration over the types the
    * specification does fix — useful when dispatching to a typed metadata view
    * per protocol, where every known case must be handled.
    *
    * The dependency runs one way, from this enum to the identifiers. Deriving
    * the identifiers back from `values` would be an initialisation cycle.
    */
  enum WellKnownEntityType(val identifier: EntityType) derives CanEqual {
    case FederationEntity         extends WellKnownEntityType(EntityType.FederationEntity)
    case OpenIdRelyingParty       extends WellKnownEntityType(EntityType.OpenIdRelyingParty)
    case OpenIdProvider           extends WellKnownEntityType(EntityType.OpenIdProvider)
    case OAuthAuthorizationServer extends WellKnownEntityType(EntityType.OAuthAuthorizationServer)
    case OAuthClient              extends WellKnownEntityType(EntityType.OAuthClient)
    case OAuthResource            extends WellKnownEntityType(EntityType.OAuthResource)
  }

  object WellKnownEntityType {

    private lazy val byIdentifier: Map[EntityType, WellKnownEntityType] =
      values.map(known => known.identifier -> known).toMap

    /** `None` for a federation-defined type this build does not know, which is
      * a normal outcome rather than an error.
      */
    def from(identifier: EntityType): Option[WellKnownEntityType] =
      byIdentifier.get(identifier)

    lazy val identifiers: Set[EntityType] = values.map(_.identifier).toSet
  }

  // ------------------------------------------------------------- other bounds

  /** Section 6.2.1: "The max_path_length constraint MUST have a value greater
    * than or equal to zero."
    *
    * Checked once, when the Subordinate Statement is decoded, instead of by the
    * chain validator on every statement it walks.
    */
  type PathLengthBound =
    DescribedAs[GreaterEqual[0], "max_path_length must not be negative"]

  type MaxPathLength = MaxPathLength.T

  object MaxPathLength extends RefinedSubtype[Int, PathLengthBound] {
    given Encoder[MaxPathLength] = Encoder.encodeInt.contramap(identity)
    given Decoder[MaxPathLength] = Decoder.decodeInt.emap(either)
  }

  /** How deep a resolver will walk `authority_hints` before giving up. Zero
    * would mean no chain could ever be built, so the bound is positive rather
    * than merely non-negative.
    */
  type SearchDepth = SearchDepth.T

  object SearchDepth extends RefinedSubtype[Int, Positive]

  /** Section 3.2: "The Entity Statement's kid (Key ID) header parameter value
    * MUST be a non-zero length string."
    *
    * Without this a statement carrying `"kid": ""` would be looked up literally
    * and simply not match, reporting a missing key rather than the malformed
    * header it actually is.
    */
  type KeyIdentifier = DescribedAs[Not[Blank], "kid header parameter must not be blank"]

  type KeyId = KeyId.T

  object KeyId extends RefinedSubtype[String, KeyIdentifier]

  /** Section 7.1: the identifier of a Trust Mark's type, which "MUST be
    * collision-resistant across multiple federations" and is RECOMMENDED to be
    * a URL naming the federation or trust framework.
    *
    * Left open rather than constrained to a URL: the requirement is
    * collision-resistance, not a syntax, and it keys the `trust_mark_issuers`
    * and `trust_mark_owners` claims of Trust Anchors this build has never seen.
    */
  type TrustMarkTypeIdentifier =
    DescribedAs[Not[Blank], "trust mark type identifier must not be blank"]

  type TrustMarkType = TrustMarkType.T

  object TrustMarkType extends RefinedSubtype[String, TrustMarkTypeIdentifier] {
    given Encoder[TrustMarkType]    = Encoder.encodeString.contramap(identity)
    given Decoder[TrustMarkType]    = Decoder.decodeString.emap(either)
    given KeyEncoder[TrustMarkType] = KeyEncoder.encodeKeyString.contramap(identity)
    given KeyDecoder[TrustMarkType] = KeyDecoder.instance(option)
  }
}
