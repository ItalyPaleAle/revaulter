import { concatBytes } from '@awasm/noble/utils.js'
import { hexToBytes } from '@noble/curves/utils.js'
import { ml_dsa44, ml_dsa65, ml_dsa87 } from '@noble/post-quantum/ml-dsa.js'

import { asBuf, base64UrlToBytes, bytesToBase64Url } from '$lib/utils'
import type { V2AkpSigningJwk, V2MlDsaSigningAlgorithm } from '$lib/v2-types'

/** Size of μ, the FIPS 204 message representative carried in ML-DSA sign requests */
export const MLDSA_MU_SIZE = 64

/**
 * Fixed DER prefixes of the SPKI encoding of ML-DSA public keys (RFC 9881), up to the start of the key
 * Each contains the SEQUENCE, the AlgorithmIdentifier with the id-ml-dsa-* OID and no parameters, and the BIT STRING header
 */
const MLDSA_SPKI_PREFIXES: Record<V2MlDsaSigningAlgorithm, Uint8Array> = {
    'ML-DSA-44': hexToBytes('30820532300b06096086480165030403110382052100'),
    'ML-DSA-65': hexToBytes('308207b2300b0609608648016503040312038207a100'),
    'ML-DSA-87': hexToBytes('30820a32300b060960864801650304031303820a2100'),
}

/** Reports whether a signing algorithm is one of the ML-DSA parameter sets */
export function isMlDsaSigningAlgorithm(algorithm: string): algorithm is V2MlDsaSigningAlgorithm {
    return algorithm === 'ML-DSA-44' || algorithm === 'ML-DSA-65' || algorithm === 'ML-DSA-87'
}

function mlDsaFor(algorithm: V2MlDsaSigningAlgorithm) {
    switch (algorithm) {
        case 'ML-DSA-44':
            return ml_dsa44
        case 'ML-DSA-65':
            return ml_dsa65
        case 'ML-DSA-87':
            return ml_dsa87
    }
}

/**
 * Derives a deterministic ML-DSA key pair from HKDF input key material
 * The 256 derived bits become the FIPS 204 key generation seed
 */
export async function deriveMlDsaKeyPair(
    ikm: CryptoKey,
    info: Uint8Array,
    algorithm: V2MlDsaSigningAlgorithm
): Promise<{ secretKey: Uint8Array; publicJwk: V2AkpSigningJwk }> {
    const rawBits = await crypto.subtle.deriveBits(
        { name: 'HKDF', hash: 'SHA-256', salt: asBuf(new Uint8Array()), info: asBuf(info) },
        ikm,
        256
    )
    const seed = new Uint8Array(rawBits)
    const { publicKey, secretKey } = mlDsaFor(algorithm).keygen(seed)
    seed.fill(0)

    return {
        secretKey,
        publicJwk: {
            kty: 'AKP',
            alg: algorithm,
            pub: bytesToBase64Url(publicKey),
        },
    }
}

/**
 * Signs a message with pure ML-DSA and an empty context, returning the FIPS 204 signature
 * Signatures are hedged with fresh randomness, so they differ every time
 */
export async function signMessageMlDsa(
    algorithm: V2MlDsaSigningAlgorithm,
    secretKey: Uint8Array,
    message: Uint8Array
): Promise<Uint8Array> {
    const dsa = mlDsaFor(algorithm)
    const sig = dsa.sign(message, secretKey)
    if (sig.length !== dsa.lengths.signature) {
        throw new Error(`Expected ${dsa.lengths.signature}-byte ${algorithm} signature, got ${sig.length}`)
    }
    return sig
}

/**
 * Signs μ, the message representative computed from the public key and the message, with ML-DSA
 * Produces the same pure ML-DSA signature (with an empty context) as signing the message directly
 * Mirrors (*SigningKey).Sign in internal/clientlib/cryptocore/signing.go
 */
export async function signMuMlDsa(
    algorithm: V2MlDsaSigningAlgorithm,
    secretKey: Uint8Array,
    mu: Uint8Array
): Promise<Uint8Array> {
    if (mu.length !== MLDSA_MU_SIZE) {
        throw new Error(`Expected ${MLDSA_MU_SIZE}-byte μ, got ${mu.length}`)
    }

    const dsa = mlDsaFor(algorithm)
    const sig = dsa.internal.sign(mu, secretKey, { externalMu: true })
    if (sig.length !== dsa.lengths.signature) {
        throw new Error(`Expected ${dsa.lengths.signature}-byte ${algorithm} signature, got ${sig.length}`)
    }

    return sig
}

/**
 * Encodes an ML-DSA public JWK as DER SubjectPublicKeyInfo (RFC 9881)
 * WebCrypto does not support ML-DSA, so we concatenate the fixed SPKI prefix and raw public key
 */
export function mlDsaSigningJwkToSpki(jwk: V2AkpSigningJwk): Uint8Array {
    const prefix = MLDSA_SPKI_PREFIXES[jwk.alg]
    const pub = base64UrlToBytes(jwk.pub)
    if (!prefix || pub.length !== mlDsaFor(jwk.alg).lengths.publicKey) {
        throw new Error('Invalid ML-DSA public JWK')
    }

    return concatBytes(prefix, pub)
}
