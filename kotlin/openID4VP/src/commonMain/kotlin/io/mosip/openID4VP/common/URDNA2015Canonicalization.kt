package io.mosip.openID4VP.common

import com.apicatalog.jsonld.document.Document
import com.apicatalog.jsonld.document.JsonDocument
import com.apicatalog.jsonld.http.media.MediaType
import com.apicatalog.jsonld.loader.DocumentLoader
import com.apicatalog.jsonld.loader.DocumentLoaderOptions
import foundation.identity.jsonld.ConfigurableDocumentLoader
import foundation.identity.jsonld.JsonLDObject
import info.weboftrust.ldsignatures.LdProof
import info.weboftrust.ldsignatures.canonicalizer.URDNA2015Canonicalizer
import jakarta.json.Json
import jakarta.json.JsonStructure
import jakarta.json.JsonValue
import java.io.StringReader
import java.net.URI

/**
 * PATCHED (CCC-Wallet fork) — drop-in replacement for inji-openid4vp 0.7.0's
 * io.mosip.openID4VP.common.URDNA2015Canonicalization.
 *
 * Original behaviour was preserved (JsonLDObject.fromJson -> set documentLoader ->
 * LdProof.getFromJsonLDObject -> URDNA2015Canonicalizer().canonicalize -> base64url),
 * with TWO fixes to the document loader used during VP canonicalization:
 *
 *  1. localCache seeded with the VP-envelope @contexts the builder hardcodes
 *     (credentials/v1, ed25519-2020, jws-2020). The stock loader live-fetches these
 *     and its underlying client does NOT follow the 302 that the
 *     w3id.org/security/suites/ed25519-2020 and jws-2020 contexts return ->
 *     LOADING_REMOTE_CONTEXT_FAILED. Serving
 *     them from cache removes the network fetch (and the redirect) entirely.
 *  2. ProtectedStrippingLoader wrapper (same as the fork's DataIntegrityCanonizeModule)
 *     so VCDM v2 (@protected) combined with a custom context that redefines a term
 *     (e.g. validUntil) expands instead of throwing "protected term redefinition".
 *     Stripping @protected does NOT change term->IRI mappings, so the canonical
 *     N-Quads (and therefore the signature) are identical.
 *
 * The embedded VC's own @contexts (not in the cache) are still fetched normally.
 */
object URDNA2015Canonicalization {

    fun canonicalize(jsonString: String): String {
        val jsonLdObject = JsonLDObject.fromJson(jsonString)
        jsonLdObject.documentLoader = ProtectedStrippingLoader(buildBaseLoader())
        val ldProof = LdProof.getFromJsonLDObject(jsonLdObject)
        val canonicalHashBytes = URDNA2015Canonicalizer().canonicalize(ldProof, jsonLdObject)
        return encodeToBase64Url(canonicalHashBytes)
    }

    private fun buildBaseLoader(): ConfigurableDocumentLoader {
        val loader = ConfigurableDocumentLoader()
        loader.isEnableHttp = true
        loader.isEnableHttps = true
        loader.isEnableFile = false
        loader.isEnableLocalCache = true
        loader.localCache = hashMapOf(
            URI.create("https://www.w3.org/2018/credentials/v1") to jsonDocumentOf(CREDENTIALS_V1_CONTEXT),
            URI.create("https://w3id.org/security/suites/ed25519-2020/v1") to jsonDocumentOf(ED25519_2020_CONTEXT),
            URI.create("https://w3id.org/security/suites/jws-2020/v1") to jsonDocumentOf(JWS_2020_CONTEXT),
            // Embedded-VC @context for the ccp-pilot / De Anza "identification" credential.
            // w3id.org/identification/v1rc1 302-redirects to digitalbazaar.github.io, which the
            // loader will not follow -> LOADING_REMOTE_CONTEXT_FAILED during VP canonicalization.
            // Serve the redirect target's content from cache. (credentials/v2, the VC's other
            // @context, is served directly by www.w3.org with no redirect, so it still fetches.)
            URI.create("https://w3id.org/identification/v1rc1") to jsonDocumentOf(IDENTIFICATION_V1RC1_CONTEXT),
        )
        return loader
    }

    private fun jsonDocumentOf(json: String): JsonDocument {
        val structure = Json.createReader(StringReader(json)).read()
        return JsonDocument.of(MediaType.JSON_LD, structure)
    }

    private const val CREDENTIALS_V1_CONTEXT = """{"@context":{"@version":1.1,"@protected":true,"id":"@id","type":"@type","VerifiableCredential":{"@id":"https://www.w3.org/2018/credentials#VerifiableCredential","@context":{"@version":1.1,"@protected":true,"id":"@id","type":"@type","cred":"https://www.w3.org/2018/credentials#","sec":"https://w3id.org/security#","xsd":"http://www.w3.org/2001/XMLSchema#","credentialSchema":{"@id":"cred:credentialSchema","@type":"@id","@context":{"@version":1.1,"@protected":true,"id":"@id","type":"@type","cred":"https://www.w3.org/2018/credentials#","JsonSchemaValidator2018":"cred:JsonSchemaValidator2018"}},"credentialStatus":{"@id":"cred:credentialStatus","@type":"@id"},"credentialSubject":{"@id":"cred:credentialSubject","@type":"@id"},"evidence":{"@id":"cred:evidence","@type":"@id"},"expirationDate":{"@id":"cred:expirationDate","@type":"xsd:dateTime"},"holder":{"@id":"cred:holder","@type":"@id"},"issued":{"@id":"cred:issued","@type":"xsd:dateTime"},"issuer":{"@id":"cred:issuer","@type":"@id"},"issuanceDate":{"@id":"cred:issuanceDate","@type":"xsd:dateTime"},"proof":{"@id":"sec:proof","@type":"@id","@container":"@graph"},"refreshService":{"@id":"cred:refreshService","@type":"@id","@context":{"@version":1.1,"@protected":true,"id":"@id","type":"@type","cred":"https://www.w3.org/2018/credentials#","ManualRefreshService2018":"cred:ManualRefreshService2018"}},"termsOfUse":{"@id":"cred:termsOfUse","@type":"@id"},"validFrom":{"@id":"cred:validFrom","@type":"xsd:dateTime"},"validUntil":{"@id":"cred:validUntil","@type":"xsd:dateTime"}}},"VerifiablePresentation":{"@id":"https://www.w3.org/2018/credentials#VerifiablePresentation","@context":{"@version":1.1,"@protected":true,"id":"@id","type":"@type","cred":"https://www.w3.org/2018/credentials#","sec":"https://w3id.org/security#","holder":{"@id":"cred:holder","@type":"@id"},"proof":{"@id":"sec:proof","@type":"@id","@container":"@graph"},"verifiableCredential":{"@id":"cred:verifiableCredential","@type":"@id","@container":"@graph"}}},"EcdsaSecp256k1Signature2019":{"@id":"https://w3id.org/security#EcdsaSecp256k1Signature2019","@context":{"@version":1.1,"@protected":true,"id":"@id","type":"@type","sec":"https://w3id.org/security#","xsd":"http://www.w3.org/2001/XMLSchema#","challenge":"sec:challenge","created":{"@id":"http://purl.org/dc/terms/created","@type":"xsd:dateTime"},"domain":"sec:domain","expires":{"@id":"sec:expiration","@type":"xsd:dateTime"},"jws":"sec:jws","nonce":"sec:nonce","proofPurpose":{"@id":"sec:proofPurpose","@type":"@vocab","@context":{"@version":1.1,"@protected":true,"id":"@id","type":"@type","sec":"https://w3id.org/security#","assertionMethod":{"@id":"sec:assertionMethod","@type":"@id","@container":"@set"},"authentication":{"@id":"sec:authenticationMethod","@type":"@id","@container":"@set"}}},"proofValue":"sec:proofValue","verificationMethod":{"@id":"sec:verificationMethod","@type":"@id"}}},"EcdsaSecp256r1Signature2019":{"@id":"https://w3id.org/security#EcdsaSecp256r1Signature2019","@context":{"@version":1.1,"@protected":true,"id":"@id","type":"@type","sec":"https://w3id.org/security#","xsd":"http://www.w3.org/2001/XMLSchema#","challenge":"sec:challenge","created":{"@id":"http://purl.org/dc/terms/created","@type":"xsd:dateTime"},"domain":"sec:domain","expires":{"@id":"sec:expiration","@type":"xsd:dateTime"},"jws":"sec:jws","nonce":"sec:nonce","proofPurpose":{"@id":"sec:proofPurpose","@type":"@vocab","@context":{"@version":1.1,"@protected":true,"id":"@id","type":"@type","sec":"https://w3id.org/security#","assertionMethod":{"@id":"sec:assertionMethod","@type":"@id","@container":"@set"},"authentication":{"@id":"sec:authenticationMethod","@type":"@id","@container":"@set"}}},"proofValue":"sec:proofValue","verificationMethod":{"@id":"sec:verificationMethod","@type":"@id"}}},"Ed25519Signature2018":{"@id":"https://w3id.org/security#Ed25519Signature2018","@context":{"@version":1.1,"@protected":true,"id":"@id","type":"@type","sec":"https://w3id.org/security#","xsd":"http://www.w3.org/2001/XMLSchema#","challenge":"sec:challenge","created":{"@id":"http://purl.org/dc/terms/created","@type":"xsd:dateTime"},"domain":"sec:domain","expires":{"@id":"sec:expiration","@type":"xsd:dateTime"},"jws":"sec:jws","nonce":"sec:nonce","proofPurpose":{"@id":"sec:proofPurpose","@type":"@vocab","@context":{"@version":1.1,"@protected":true,"id":"@id","type":"@type","sec":"https://w3id.org/security#","assertionMethod":{"@id":"sec:assertionMethod","@type":"@id","@container":"@set"},"authentication":{"@id":"sec:authenticationMethod","@type":"@id","@container":"@set"}}},"proofValue":"sec:proofValue","verificationMethod":{"@id":"sec:verificationMethod","@type":"@id"}}},"RsaSignature2018":{"@id":"https://w3id.org/security#RsaSignature2018","@context":{"@version":1.1,"@protected":true,"challenge":"sec:challenge","created":{"@id":"http://purl.org/dc/terms/created","@type":"xsd:dateTime"},"domain":"sec:domain","expires":{"@id":"sec:expiration","@type":"xsd:dateTime"},"jws":"sec:jws","nonce":"sec:nonce","proofPurpose":{"@id":"sec:proofPurpose","@type":"@vocab","@context":{"@version":1.1,"@protected":true,"id":"@id","type":"@type","sec":"https://w3id.org/security#","assertionMethod":{"@id":"sec:assertionMethod","@type":"@id","@container":"@set"},"authentication":{"@id":"sec:authenticationMethod","@type":"@id","@container":"@set"}}},"proofValue":"sec:proofValue","verificationMethod":{"@id":"sec:verificationMethod","@type":"@id"}}},"proof":{"@id":"https://w3id.org/security#proof","@type":"@id","@container":"@graph"}}}"""

    private const val ED25519_2020_CONTEXT = """{"@context":{"id":"@id","type":"@type","@protected":true,"proof":{"@id":"https://w3id.org/security#proof","@type":"@id","@container":"@graph"},"Ed25519VerificationKey2020":{"@id":"https://w3id.org/security#Ed25519VerificationKey2020","@context":{"@protected":true,"id":"@id","type":"@type","controller":{"@id":"https://w3id.org/security#controller","@type":"@id"},"revoked":{"@id":"https://w3id.org/security#revoked","@type":"http://www.w3.org/2001/XMLSchema#dateTime"},"publicKeyMultibase":{"@id":"https://w3id.org/security#publicKeyMultibase","@type":"https://w3id.org/security#multibase"}}},"Ed25519Signature2020":{"@id":"https://w3id.org/security#Ed25519Signature2020","@context":{"@protected":true,"id":"@id","type":"@type","challenge":"https://w3id.org/security#challenge","created":{"@id":"http://purl.org/dc/terms/created","@type":"http://www.w3.org/2001/XMLSchema#dateTime"},"domain":"https://w3id.org/security#domain","expires":{"@id":"https://w3id.org/security#expiration","@type":"http://www.w3.org/2001/XMLSchema#dateTime"},"nonce":"https://w3id.org/security#nonce","proofPurpose":{"@id":"https://w3id.org/security#proofPurpose","@type":"@vocab","@context":{"@protected":true,"id":"@id","type":"@type","assertionMethod":{"@id":"https://w3id.org/security#assertionMethod","@type":"@id","@container":"@set"},"authentication":{"@id":"https://w3id.org/security#authenticationMethod","@type":"@id","@container":"@set"},"capabilityInvocation":{"@id":"https://w3id.org/security#capabilityInvocationMethod","@type":"@id","@container":"@set"},"capabilityDelegation":{"@id":"https://w3id.org/security#capabilityDelegationMethod","@type":"@id","@container":"@set"},"keyAgreement":{"@id":"https://w3id.org/security#keyAgreementMethod","@type":"@id","@container":"@set"}}},"proofValue":{"@id":"https://w3id.org/security#proofValue","@type":"https://w3id.org/security#multibase"},"verificationMethod":{"@id":"https://w3id.org/security#verificationMethod","@type":"@id"}}}}}"""

    private const val JWS_2020_CONTEXT = """{"@context":{"privateKeyJwk":{"@id":"https://w3id.org/security#privateKeyJwk","@type":"@json"},"JsonWebKey2020":{"@id":"https://w3id.org/security#JsonWebKey2020","@context":{"@protected":true,"id":"@id","type":"@type","publicKeyJwk":{"@id":"https://w3id.org/security#publicKeyJwk","@type":"@json"}}},"JsonWebSignature2020":{"@id":"https://w3id.org/security#JsonWebSignature2020","@context":{"@protected":true,"id":"@id","type":"@type","challenge":"https://w3id.org/security#challenge","created":{"@id":"http://purl.org/dc/terms/created","@type":"http://www.w3.org/2001/XMLSchema#dateTime"},"domain":"https://w3id.org/security#domain","expires":{"@id":"https://w3id.org/security#expiration","@type":"http://www.w3.org/2001/XMLSchema#dateTime"},"jws":"https://w3id.org/security#jws","nonce":"https://w3id.org/security#nonce","proofPurpose":{"@id":"https://w3id.org/security#proofPurpose","@type":"@vocab","@context":{"@protected":true,"id":"@id","type":"@type","assertionMethod":{"@id":"https://w3id.org/security#assertionMethod","@type":"@id","@container":"@set"},"authentication":{"@id":"https://w3id.org/security#authenticationMethod","@type":"@id","@container":"@set"},"capabilityInvocation":{"@id":"https://w3id.org/security#capabilityInvocationMethod","@type":"@id","@container":"@set"},"capabilityDelegation":{"@id":"https://w3id.org/security#capabilityDelegationMethod","@type":"@id","@container":"@set"},"keyAgreement":{"@id":"https://w3id.org/security#keyAgreementMethod","@type":"@id","@container":"@set"}}},"verificationMethod":{"@id":"https://w3id.org/security#verificationMethod","@type":"@id"}}}}}"""

    // Content of https://digitalbazaar.github.io/identification-vocab/contexts/v1rc1.jsonld
    // (the redirect target of https://w3id.org/identification/v1rc1). @protected flags are removed
    // at load time by ProtectedStrippingLoader, so combining this with VCDM v2 (which @protects
    // issuer/validFrom/validUntil) does not raise "protected term redefinition".
    private const val IDENTIFICATION_V1RC1_CONTEXT = """{"@context":{"@protected":true,"id":"@id","type":"@type","name":"https://schema.org/name","IdentificationDocumentCredential":"https://w3id.org/identification#IdentificationDocumentCredential","IdentificationDocument":{"@id":"https://w3id.org/identification#IdentificationDocument","@context":{"@protected":true,"id":"@id","type":"@type","aamvaDhsCompliance":"https://w3id.org/vdl/aamva#dhsCompliance","aamvaDhsComplianceText":"https://w3id.org/vdl/aamva#dhsCompliance_text","aamvaDomesticDrivingPrivileges":{"@id":"https://w3id.org/vdl/aamva#domesticDrivingPrivileges","@type":"@json"},"documentIdentifier":"https://w3id.org/identification#documentIdentifier","issuer":{"@id":"https://www.w3.org/2018/credentials#issuer","@type":"@id"},"restrictions":"https://w3id.org/identification#restrictions","validFrom":{"@id":"https://www.w3.org/2018/credentials#validFrom","@type":"http://www.w3.org/2001/XMLSchema#dateTime"},"validUntil":{"@id":"https://www.w3.org/2018/credentials#validUntil","@type":"http://www.w3.org/2001/XMLSchema#dateTime"}}},"Observation":{"@id":"https://schema.org/Observation","@context":{"@protected":true,"id":"@id","type":"@type","description":"https://schema.org/description","observationDate":{"@id":"https://schema.org/observationDate","@type":"http://www.w3.org/2001/XMLSchema#dateTime"},"unitCode":"https://schema.org/unitCode","value":{"@id":"https://schema.org/value","@type":"http://www.w3.org/2001/XMLSchema#unsignedInt"},"variableMeasured":"https://schema.org/variableMeasured"}},"PostalAddress":{"@id":"https://schema.org/PostalAddress","@context":{"@protected":true,"id":"@id","type":"@type","streetAddress":"https://schema.org/streetAddress","addressRegion":"https://schema.org/addressRegion","addressLocality":"https://schema.org/addressLocality","addressCountry":"https://schema.org/addressCountry","postalCode":"https://schema.org/postalCode"}},"Person":{"@id":"https://schema.org/Person","@context":{"@protected":true,"id":"@id","type":"@type","additionalName":"https://schema.org/additionalName","address":"https://schema.org/address","birthDate":{"@id":"https://schema.org/birthDate","@type":"https://schema.org/Date"},"email":"https://schema.org/email","eyeColor":"https://w3id.org/vdl#eyeColour","familyName":"https://schema.org/familyName","givenName":"https://schema.org/givenName","height":"https://schema.org/height","hairColor":"https://w3id.org/vdl#hairColour","identificationDocument":"https://w3id.org/identification#identificationDocument","image":"https://schema.org/image","telephone":"https://schema.org/telephone","weight":"https://schema.org/weight"}}}}"""
}

/**
 * Delegates fetching/caching to a wrapped loader, then recursively removes every
 * `@protected` flag from the returned JSON-LD context. Copied from the fork's
 * io.mosip.residentapp.DataIntegrityCanonizeModule (proven to compile + work).
 */
private class ProtectedStrippingLoader(private val delegate: DocumentLoader) : DocumentLoader {

    override fun loadDocument(url: URI, options: DocumentLoaderOptions): Document {
        val doc = delegate.loadDocument(url, options)
        val content = doc.jsonContent
        if (!content.isPresent) return doc
        val stripped = stripProtected(content.get()) as JsonStructure
        val newDoc = JsonDocument.of(doc.contentType, stripped)
        doc.documentUrl?.let { newDoc.documentUrl = it }
        doc.contextUrl?.let { newDoc.contextUrl = it }
        return newDoc
    }

    private fun stripProtected(value: JsonValue): JsonValue =
        when (value.valueType) {
            JsonValue.ValueType.OBJECT -> {
                val builder = Json.createObjectBuilder()
                for (entry in value.asJsonObject().entries) {
                    if (entry.key == "@protected") continue
                    builder.add(entry.key, stripProtected(entry.value))
                }
                builder.build()
            }
            JsonValue.ValueType.ARRAY -> {
                val builder = Json.createArrayBuilder()
                for (item in value.asJsonArray()) builder.add(stripProtected(item))
                builder.build()
            }
            else -> value
        }
}
