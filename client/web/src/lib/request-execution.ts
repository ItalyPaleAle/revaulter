import {
    computeSigningKeyThumbprint,
    decryptOperationValue,
    decryptRequestPayload,
    deriveOperationKeyBytes,
    deriveSigningKeyPair,
    ecdsaDigestSize,
    encryptTransportEnvelope,
    SIGNING_ALGORITHMS,
    type SigningAlgorithm,
    signDigestEcdsa,
    signDigestEd25519ph,
    signingJwkToPem,
    signMessageEd25519,
} from '$lib/crypto'
import { MLDSA_MU_SIZE, signMuMlDsa } from '$lib/crypto-mldsa'
import {
    AEAD_NONCE_LENGTH,
    AEAD_TAG_LENGTH,
    buildRequestEncAAD,
    buildTransportAAD,
    isSupportedAeadAlgorithm,
    normalizeAeadAlgorithm,
    performAeadOperation,
    splitAeadCiphertextAndTag,
} from '$lib/crypto-symmetric'
import { findRequestDetailMismatch } from '$lib/request-details'
import { base64UrlToBytes, bytesToBase64Url } from '$lib/utils'
import type {
    V2PendingRequestItem,
    V2RequestDetail,
    V2RequestPayloadInner,
    V2ResponseEnvelope,
    V2SigningJwk,
} from '$lib/v2-types'
import { parseVerificationCode, type VerificationCode } from '$lib/verification-code'

export const DETAIL_MISMATCH_MESSAGE =
    "The server sent details for this request that don't match the ones shown, so it can't be approved."

/** Decryption and validation state for a request's encrypted payload */
export type PayloadState =
    | { status: 'loading' }
    | { status: 'ready'; req: V2RequestDetail; input: V2RequestPayloadInner; code: VerificationCode | null }
    | { status: 'invalid'; message: string }
    | { status: 'error'; message: string }

/**
 * Verifies that a fetched request detail matches the listed item, decrypts its inner payload, and parses its verification code
 */
export async function decryptAndValidateRequestPayload(params: {
    item: V2PendingRequestItem
    req: V2RequestDetail
    userId: string
    primaryKey: Uint8Array
}): Promise<PayloadState> {
    const { item, req, userId, primaryKey } = params

    if (findRequestDetailMismatch(item, req, userId) !== null) {
        return { status: 'invalid', message: DETAIL_MISMATCH_MESSAGE }
    }

    let input: V2RequestPayloadInner
    try {
        input = await decryptRequestPayload({
            userId,
            primaryKey,
            kemCiphertext: req.encryptedRequest.kemCiphertext,
            nonce: req.encryptedRequest.nonce,
            ciphertext: req.encryptedRequest.ciphertext,
            aad: buildRequestEncAAD(req.algorithm, req.keyLabel, req.operation),
        })
    } catch {
        return { status: 'invalid', message: "This request can't be decrypted, so it can't be approved." }
    }

    // Requests from older clients have no code
    if (input.verificationCode === undefined || input.verificationCode === '') {
        return { status: 'ready', req, input, code: null }
    }

    const code = typeof input.verificationCode === 'string' ? parseVerificationCode(input.verificationCode) : null
    if (!code) {
        return { status: 'invalid', message: "This request has an invalid verification code, so it can't be approved." }
    }

    return { status: 'ready', req, input, code }
}

/**
 * Executes a verified request (`sign`, `encrypt`, or `decrypt`) locally and encrypts the response to the client's transport key
 */
export async function buildResponseEnvelope(params: {
    req: V2RequestDetail
    input: V2RequestPayloadInner
    userId: string
    primaryKey: Uint8Array
}): Promise<{ envelope: V2ResponseEnvelope; publicKey?: { jwk: V2SigningJwk; pem: string } }> {
    const { req, input, userId, primaryKey } = params

    // Validate the algorithm against what the operation supports
    switch (req.operation) {
        case 'sign':
            if (!SIGNING_ALGORITHMS.includes(req.algorithm as SigningAlgorithm)) {
                throw new Error(`Unsupported signing algorithm: ${req.algorithm}`)
            }
            break

        case 'encrypt':
        case 'decrypt':
            if (!isSupportedAeadAlgorithm(req.algorithm)) {
                throw new Error(`Unsupported algorithm: ${req.algorithm}`)
            }
            break

        default:
            throw new Error(`Unsupported operation: ${req.operation}`)
    }

    const value = base64UrlToBytes(input.value)
    const aad = input.additionalData ? base64UrlToBytes(input.additionalData) : new Uint8Array()

    let resultPlain: Uint8Array
    let publicKey: { jwk: V2SigningJwk; pem: string } | undefined
    switch (req.operation) {
        case 'sign': {
            // Sign operations carry only the algorithm-specific signing bytes in `value`
            // `nonce`, `tag`, and `additionalData` must be empty — enforced here because the server cannot inspect the decrypted inner payload
            if (input.nonce) {
                throw new Error('sign: nonce must be empty')
            }
            if (input.tag) {
                throw new Error('sign: tag must be empty')
            }
            if (input.additionalData) {
                throw new Error('sign: additionalData must be empty')
            }

            const { secretKey, publicJwk } = await deriveSigningKeyPair({
                userId,
                keyLabel: req.keyLabel,
                algorithm: req.algorithm,
                primaryKey,
            })

            let signature: Uint8Array
            try {
                switch (req.algorithm) {
                    case 'ES256':
                    case 'ES384':
                    case 'ES512': {
                        // ECDSA requests always carry a pre-computed SHA-256, SHA-384, or SHA-512 digest
                        const digestSize = ecdsaDigestSize(req.algorithm)
                        if (value.length !== digestSize) {
                            throw new Error(`sign: ${req.algorithm} digest must be exactly ${digestSize} bytes`)
                        }
                        signature = await signDigestEcdsa(req.algorithm, secretKey, value)
                        break
                    }

                    case 'Ed25519':
                        // For Ed25519 the value is not pre-hashed
                        signature = await signMessageEd25519(secretKey, value)
                        break

                    case 'Ed25519ph':
                        // Variant of Ed25519 where the value is prehashed
                        // Note that this is a different algorithm than Ed25519, and signatures are incompatible
                        if (value.length !== 64) {
                            throw new Error('sign: Ed25519ph digest must be exactly 64 bytes')
                        }
                        signature = await signDigestEd25519ph(secretKey, value)
                        break

                    case 'ML-DSA-44':
                    case 'ML-DSA-65':
                    case 'ML-DSA-87':
                        // For ML-DSA, the value is μ, which the requester computed from the message and the public key
                        // Signing it gives the pure ML-DSA signature of the message, with an empty context
                        if (value.length !== MLDSA_MU_SIZE) {
                            throw new Error(`sign: ${req.algorithm} μ must be exactly ${MLDSA_MU_SIZE} bytes`)
                        }
                        signature = await signMuMlDsa(req.algorithm, secretKey, value)
                        break

                    default:
                        throw new Error(`Unsupported signing algorithm: ${req.algorithm}`)
                }
            } finally {
                secretKey.fill(0)
            }

            const [pem, signingKeyId] = await Promise.all([
                signingJwkToPem(publicJwk),
                computeSigningKeyThumbprint(publicJwk),
            ])
            publicKey = { jwk: publicJwk, pem }
            resultPlain = new TextEncoder().encode(
                JSON.stringify({
                    state: req.state,
                    operation: req.operation,
                    algorithm: req.algorithm,
                    keyLabel: req.keyLabel,
                    signingKeyId,
                    signature: bytesToBase64Url(signature),
                })
            )
            break
        }

        case 'encrypt': {
            // Encrypt always generates a fresh random nonce; a CLI-supplied nonce would risk reuse under the same key, breaking AEAD security
            if (input.nonce) {
                throw new Error('encrypt: nonce must be empty')
            }
            if (input.tag) {
                throw new Error('encrypt: tag must be empty')
            }

            const operationKey = await deriveOperationKeyBytes({
                userId,
                keyLabel: req.keyLabel,
                algorithm: req.algorithm,
                primaryKey,
            })

            // Dispatch on the normalized algorithm; the validation switch above already gated unsupported values
            const primitive = normalizeAeadAlgorithm(req.algorithm)
            if (!primitive) {
                throw new Error(`Unsupported algorithm: ${req.algorithm}`)
            }

            const nonce = crypto.getRandomValues(new Uint8Array(AEAD_NONCE_LENGTH[primitive]))
            const combined = await performAeadOperation(primitive, {
                mode: 'encrypt',
                keyBytes: operationKey,
                value,
                nonce,
                aad,
            })

            const split = splitAeadCiphertextAndTag(combined, AEAD_TAG_LENGTH)

            resultPlain = new TextEncoder().encode(
                JSON.stringify({
                    state: req.state,
                    operation: req.operation,
                    algorithm: req.algorithm,
                    value: bytesToBase64Url(split.data),
                    nonce: bytesToBase64Url(nonce),
                    tag: bytesToBase64Url(split.tag),
                    additionalData: input.additionalData || undefined,
                })
            )
            break
        }

        case 'decrypt': {
            const plain = await decryptOperationValue({
                userId,
                keyLabel: req.keyLabel,
                algorithm: req.algorithm,
                primaryKey,
                value,
                nonce: input.nonce,
                tag: input.tag,
                aad,
            })

            resultPlain = new TextEncoder().encode(
                JSON.stringify({
                    state: req.state,
                    operation: req.operation,
                    algorithm: req.algorithm,
                    value: bytesToBase64Url(plain),
                })
            )
            break
        }

        default:
            throw new Error(`Unsupported operation: ${req.operation}`)
    }

    const transportAAD = buildTransportAAD(req.state, req.operation, req.algorithm)
    const envelope = await encryptTransportEnvelope(req.state, input.clientTransportKey, resultPlain, transportAAD)

    return { envelope, publicKey }
}
