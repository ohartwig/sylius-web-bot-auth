<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig <mail@ole-hartwig.eu>
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\SyliusWebBotAuth\Key;

/**
 * Derives Ed25519 key pairs deterministically from configured seeds.
 *
 * Deterministic so that every application instance behind a load balancer
 * publishes the same directory — a per-process random key would make the
 * directory contradict itself.
 *
 * The seeds are secrets and must be configured explicitly. Deriving them from
 * APP_SECRET would be convenient and wrong: the signing identity would then be
 * impossible to rotate without invalidating sessions, and anything that leaks
 * APP_SECRET would also let an attacker sign as this bot.
 */
final class SeedKeyProvider implements KeyProviderInterface
{
    /**
     * The public key is published, so a guessable seed can be found offline by
     * deriving candidates and comparing. 32 random bytes, raw or encoded, never
     * come out shorter than this.
     */
    public const MINIMUM_SEED_LENGTH = 32;

    /** @var list<SigningKey>|null */
    private ?array $keys = null;

    /**
     * @param list<array{seed: string, not_before?: int|null, expires_at?: int|null}> $seedConfigs
     */
    public function __construct(private readonly array $seedConfigs)
    {
    }

    /**
     * The bundle refuses a short literal seed when the container is built. A
     * seed from an environment variable is only known here, so it is checked
     * again before a key is derived from it.
     *
     * @return list<SigningKey>
     *
     * @throws \InvalidArgumentException when a seed is shorter than MINIMUM_SEED_LENGTH
     */
    public function getKeys(): array
    {
        if (null !== $this->keys) {
            return $this->keys;
        }

        $keys = [];
        foreach ($this->seedConfigs as $config) {
            $seed = $config['seed'];
            if ('' === $seed) {
                continue;
            }

            self::assertSeedLength($seed);

            // sodium wants exactly 32 bytes; the hash maps a base64 or hex
            // encoded seed onto that length. It adds no strength to a weak one.
            $pair = sodium_crypto_sign_seed_keypair(hash('sha256', $seed, true));

            $keys[] = new SigningKey(
                publicKey: sodium_crypto_sign_publickey($pair),
                secretKey: sodium_crypto_sign_secretkey($pair),
                notBefore: $config['not_before'] ?? null,
                expiresAt: $config['expires_at'] ?? null,
            );
        }

        return $this->keys = $keys;
    }

    /** @throws \InvalidArgumentException when $seed is shorter than MINIMUM_SEED_LENGTH */
    public static function assertSeedLength(#[\SensitiveParameter] string $seed): void
    {
        if (\strlen($seed) < self::MINIMUM_SEED_LENGTH) {
            throw new \InvalidArgumentException(\sprintf(
                'A koh_web_bot_auth.keys seed must be at least %d bytes long. Generate one with: php -r \'echo base64_encode(random_bytes(32)), PHP_EOL;\'',
                self::MINIMUM_SEED_LENGTH,
            ));
        }
    }
}
