<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig <mail@ole-hartwig.eu>
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\SyliusWebBotAuth\Tests\Signature;

use Koh\SyliusWebBotAuth\Key\KeyProviderInterface;
use Koh\SyliusWebBotAuth\Key\SigningKey;

/**
 * The Ed25519 test key of RFC 9421 Appendix B.1.4, which the test vectors of
 * draft-ietf-webbotauth-httpsig-protocol-01 Appendix E.2 are signed with.
 */
final class TestVectorKey implements KeyProviderInterface
{
    /** PKCS#8 body of the RFC 9421 B.1.4 private key; the seed is its last 32 bytes. */
    private const PKCS8 = 'MC4CAQAwBQYDK2VwBCIEIJ+DYvh6SEqVTm50DFtMDoQikTmiCqirVv9mWG9qfSnF';

    /** @param list<SigningKey> $extra keys listed after the test key */
    public function __construct(private readonly array $extra = [])
    {
    }

    public static function key(): SigningKey
    {
        $pair = sodium_crypto_sign_seed_keypair(substr((string) base64_decode(self::PKCS8, true), -32));

        return new SigningKey(
            publicKey: sodium_crypto_sign_publickey($pair),
            secretKey: sodium_crypto_sign_secretkey($pair),
        );
    }

    public function getKeys(): array
    {
        return [self::key(), ...$this->extra];
    }
}
