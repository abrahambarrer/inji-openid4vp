package io.mosip.openID4VP.authorizationResponse.unsignedVPToken.types.ldp

import io.mosip.openID4VP.authorizationResponse.CredentialInputDescriptorMapping
import io.mosip.openID4VP.authorizationResponse.unsignedVPToken.UnsignedVPToken
import io.mosip.openID4VP.authorizationResponse.unsignedVPToken.UnsignedVPTokenBuilder
import io.mosip.openID4VP.authorizationResponse.vpToken.types.ldp.LdpVPToken
import io.mosip.openID4VP.authorizationResponse.vpToken.types.ldp.Proof
import io.mosip.openID4VP.common.DateUtil.formattedCurrentDateTime
import io.mosip.openID4VP.common.URDNA2015Canonicalization
import io.mosip.openID4VP.common.encodeToJsonString
import io.mosip.openID4VP.constants.SignatureSuiteAlgorithm.Ed25519Signature2020
import io.mosip.openID4VP.constants.SignatureSuiteAlgorithm.JsonWebSignature2020

typealias VPTokenSigningPayload = LdpVPToken

private const val LDP_INTERNAL_PATH = "verifiableCredential"

internal class UnsignedLdpVPTokenBuilder(
    private val id: String,
    private val holder: String,
    private val challenge: String,
    private val domain: String,
    private val signatureSuite: String
) : UnsignedVPTokenBuilder {
    override fun build(credentialInputDescriptorMappings: List<CredentialInputDescriptorMapping>): Pair<VPTokenSigningPayload?, UnsignedVPToken> {
        // PATCHED (CCC-Wallet fork): standard W3C VP-envelope @context, using VCDM **v2**.
        // The embedded VC is VCDM v2; the VP envelope MUST also be v2 so the verifier's strict
        // JSON-LD processor doesn't hit "protected term redefinition". In v2, the `verifiableCredential`
        // term carries `@context: null`, which RESETS the context for the nested VC — so the VC's own
        // contexts don't layer on top of the VP envelope. With v1 (no reset) the v1+v2 protected terms
        // (e.g. VerifiableCredential) collide on the verifier (the wallet doesn't notice because its
        // ProtectedStrippingLoader drops @protected before canonicalizing). credentials/v2 is fetched
        // directly (no redirect); the proof-suite context below is seeded in URDNA2015's localCache.
        val context = mutableListOf("https://www.w3.org/ns/credentials/v2")

        if (signatureSuite == Ed25519Signature2020.value) {
            context.add("https://w3id.org/security/suites/ed25519-2020/v1")
        }
        if (signatureSuite == JsonWebSignature2020.value) {
            context.add("https://w3id.org/security/suites/jws-2020/v1")
        }

        val verifiableCredentials = mutableListOf<Any>()

        credentialInputDescriptorMappings.forEachIndexed { index, credentialInputDescriptorMapping ->
            verifiableCredentials.add(credentialInputDescriptorMapping.credential)
            credentialInputDescriptorMapping.nestedPath = "$.$LDP_INTERNAL_PATH[$index]"
        }

        val vpTokenSigningPayload = VPTokenSigningPayload(
            context = context,
            type = listOf("VerifiablePresentation"),
            verifiableCredential = verifiableCredentials,
            id = id,
            holder = holder,
            proof = Proof(
                type = signatureSuite,
                created = formattedCurrentDateTime(),
                verificationMethod = holder,
                domain = domain,
                challenge = challenge
            )
        )

        val vpTokenSigningPayloadString = encodeToJsonString(
            vpTokenSigningPayload,
            "vpTokenSigningPayload",
            VPTokenSigningPayload::class.java.simpleName
        )

        val dataToSign =
            URDNA2015Canonicalization.canonicalize(vpTokenSigningPayloadString)
        val unsignedLdpVPToken = UnsignedLdpVPToken(dataToSign = dataToSign)

        return Pair(vpTokenSigningPayload, unsignedLdpVPToken)
    }
}