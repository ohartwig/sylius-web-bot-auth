<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig <mail@ole-hartwig.eu>
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\SyliusWebBotAuth\Tests\Signature;

use Koh\SyliusWebBotAuth\Key\SeedKeyProvider;
use Koh\SyliusWebBotAuth\Key\SigningKey;
use Koh\SyliusWebBotAuth\Signature\DirectoryResponseSigner;
use PHPUnit\Framework\TestCase;

final class DirectoryResponseSignerTest extends TestCase
{
    private const CREATED = 1735689600;

    private const BODY = '{"keys":[{"kty":"OKP","crv":"Ed25519","kid":"poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U","x":"JrQLj5P_89iXES9-vFgrIy29clF9CC_oPPsw3c5D0bs","use":"sig"}]}';

    /** draft-ietf-webbotauth-httpsig-protocol-01 Appendix E.2.3, byte for byte. */
    public function testItReproducesTheSignedDirectoryTestVector(): void
    {
        $signer = new DirectoryResponseSigner(new TestVectorKey(), 4889289600 - self::CREATED, static fn (): int => self::CREATED);

        $headers = $signer->headers('Signature-Agent.test', self::BODY);

        self::assertSame('sha-256=:CADMT2aBdV/rqQr/NIru64ERQkCobVvllA4V0fLFDu0=:', $headers['Content-Digest']);
        self::assertSame(
            'binding=("@authority";req "content-digest");created=1735689600;expires=4889289600;keyid="poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U";tag="http-message-signatures-directory"',
            $headers['Signature-Input'],
        );
        self::assertSame(
            'binding=:l6P8R67tm3kujAxbHWio7ll01qrEZ0dKD/WWlGhNYEmTnFZM8Wt0VQ9zqGfvo7T/UMkBxsigzChM1Gpz7gOVBg==:',
            $headers['Signature'],
        );
    }

    /** One signature per key that can sign, each under its own label. */
    public function testEveryUsableKeySignsUnderItsOwnLabel(): void
    {
        $second = (new SeedKeyProvider([['seed' => 'second-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx']]))->getKeys()[0];
        $notYet = (new SeedKeyProvider([['seed' => 'later-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx', 'not_before' => self::CREATED + 60]]))->getKeys()[0];
        $publicOnly = new SigningKey(publicKey: $second->publicKey);

        $headers = (new DirectoryResponseSigner(new TestVectorKey([$second, $notYet, $publicOnly]), 3600, static fn (): int => self::CREATED))
            ->headers('shop.example', '{}');

        self::assertSame(2, substr_count($headers['Signature-Input'], 'tag="http-message-signatures-directory"'));
        self::assertStringContainsString(', binding-2=("@authority";req "content-digest")', $headers['Signature-Input']);
        self::assertStringContainsString('keyid="'.$second->kid().'"', $headers['Signature-Input']);
        self::assertStringContainsString(', binding-2=:', $headers['Signature']);
    }

    public function testNothingIsAddedWithoutAKeyThatCanSign(): void
    {
        $expired = new SeedKeyProvider([['seed' => 'old-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx', 'expires_at' => 100]]);

        self::assertSame([], (new DirectoryResponseSigner($expired, 3600, static fn (): int => self::CREATED))->headers('shop.example', '{}'));
    }

    public function testTheDefaultClockAndLifetimeOutlastTheCache(): void
    {
        $headers = (new DirectoryResponseSigner(new TestVectorKey()))->headers('shop.example', '{}');

        self::assertSame(1, preg_match('/;created=(\d+);expires=(\d+);/', $headers['Signature-Input'], $match));
        self::assertSame(7 * 86400, (int) $match[2] - (int) $match[1]);
        self::assertEqualsWithDelta(time(), (int) $match[1], 5);
    }
}
