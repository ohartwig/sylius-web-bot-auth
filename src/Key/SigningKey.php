<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig <mail@ole-hartwig.eu>
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\SyliusWebBotAuth\Key;

/**
 * One Ed25519 key pair, published as a JWK in the signature directory.
 *
 * Only the public half ever leaves this object through toJwk(); the secret key
 * is held so the same object can sign: outgoing requests (RequestSigner) and
 * the directory response itself (DirectoryResponseSigner).
 */
final readonly class SigningKey implements \JsonSerializable
{
    /**
     * Wrapped, so that neither a dump nor an (array) cast carries the raw value
     * and serialize() refuses.
     */
    private ?\SensitiveParameterValue $secretKey;

    /**
     * @param string  $publicKey raw 32-byte Ed25519 public key
     * @param ?string $secretKey raw 64-byte Ed25519 secret key, if this instance can sign
     * @param ?int    $notBefore unix seconds
     * @param ?int    $expiresAt unix seconds
     */
    public function __construct(
        public string $publicKey,
        #[\SensitiveParameter] ?string $secretKey = null,
        public ?int $notBefore = null,
        public ?int $expiresAt = null,
    ) {
        $this->secretKey = null === $secretKey || '' === $secretKey ? null : new \SensitiveParameterValue($secretKey);
    }

    /**
     * RFC 7638 thumbprint: SHA-256 over the required JWK members, in
     * lexicographic order, with no whitespace — for OKP that is crv, kty, x.
     *
     * Deriving the kid instead of configuring it means it cannot drift from the
     * key it names, which is the failure that makes rotation unverifiable.
     */
    public function kid(): string
    {
        $canonical = \sprintf(
            '{"crv":"Ed25519","kty":"OKP","x":"%s"}',
            self::base64Url($this->publicKey),
        );

        return self::base64Url(hash('sha256', $canonical, true));
    }

    /**
     * @return array<string, string|int>
     */
    public function toJwk(): array
    {
        $jwk = [
            'kid' => $this->kid(),
            'kty' => 'OKP',
            'crv' => 'Ed25519',
            'x' => self::base64Url($this->publicKey),
            'use' => 'sig',
            'alg' => 'EdDSA',
        ];

        // Unix seconds, as in the draft's example directory and every JWT.
        if (null !== $this->notBefore) {
            $jwk['nbf'] = $this->notBefore;
        }

        if (null !== $this->expiresAt) {
            $jwk['exp'] = $this->expiresAt;
        }

        return $jwk;
    }

    /**
     * Whether this key may sign at $now (unix seconds): it holds the secret
     * half and $now lies inside its validity window.
     */
    public function canSignAt(int $now): bool
    {
        return null !== $this->secretKey
            && (null === $this->notBefore || $this->notBefore <= $now)
            && (null === $this->expiresAt || $now < $this->expiresAt);
    }

    /**
     * Ed25519 signature over $message. Callers check canSignAt() first.
     */
    public function sign(string $message): string
    {
        $secretKey = $this->secretKey?->getValue();
        if (!\is_string($secretKey) || '' === $secretKey) {
            throw new \LogicException('This key holds no secret half and cannot sign.');
        }

        return sodium_crypto_sign_detached($message, $secretKey);
    }

    public static function base64Url(string $raw): string
    {
        return rtrim(strtr(base64_encode($raw), '+/', '-_'), '=');
    }

    /**
     * Keeps the secret half out of dumps.
     *
     * A key object reaches a var_dump, a profiler panel or a stack-trace
     * argument list far more easily than one expects — Symfony renders
     * constructor arguments on its exception pages, and a logged trace outlives
     * the request that produced it. Without this the raw Ed25519 secret is
     * sitting there in plain text, and the only remedy for a leaked signing key
     * is rotation.
     *
     * @return array<string, mixed>
     */
    public function __debugInfo(): array
    {
        return [
            'kid' => $this->kid(),
            'publicKey' => self::base64Url($this->publicKey),
            'secretKey' => null === $this->secretKey ? null : '[redacted]',
            'notBefore' => $this->notBefore,
            'expiresAt' => $this->expiresAt,
        ];
    }

    /**
     * The public half only, in the form the directory publishes.
     *
     * @return array<string, string|int>
     */
    public function jsonSerialize(): array
    {
        return $this->toJwk();
    }

    /**
     * Refused: a serialised key ends up in a cache, a session or a queue, none
     * of which is a place for a signing secret.
     *
     * @return array<string, mixed>
     */
    public function __serialize(): array
    {
        throw new \LogicException('A signing key must not be serialised.');
    }
}
