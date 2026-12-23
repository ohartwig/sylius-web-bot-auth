<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig <mail@ole-hartwig.eu>
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\SyliusWebBotAuth\Tests\Signature;

use Koh\SyliusWebBotAuth\Key\KeyProviderInterface;
use Koh\SyliusWebBotAuth\Key\SeedKeyProvider;
use Koh\SyliusWebBotAuth\Key\SigningKey;
use Koh\SyliusWebBotAuth\Signature\RequestSigner;
use Koh\SyliusWebBotAuth\Signature\SignatureSerializer;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class RequestSignerTest extends TestCase
{
    private const CREATED = 1735689600;

    /**
     * draft-ietf-webbotauth-httpsig-protocol-01 Appendix E.2.1: a byte-exact
     * reproduction of the Ed25519 vector proves the signature base, the
     * parameter serialisation and the dictionary form of Signature-Agent.
     */
    public function testItReproducesTheEd25519TestVector(): void
    {
        $signer = new RequestSigner(new TestVectorKey(), 'https://signature-agent.test', 4889289600 - self::CREATED, static fn (): int => self::CREATED);

        $headers = $signer->sign(
            'GET',
            'https://example.com/foo',
            label: 'sig2',
            components: ['@authority'],
            nonce: 'n9p433xm+NJ3ph3upfBIGmsuwHw387YV7Q/F+6BSpGCVjYCqQw6rznNA8PVVLySrAWsv0hQtFioQb6E1YsauiA==',
        );

        self::assertSame('sig2="https://signature-agent.test"', $headers['Signature-Agent']);
        self::assertSame(
            'sig2=("@authority" "signature-agent";key="sig2");created=1735689600;keyid="poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U";alg="ed25519";expires=4889289600;nonce="n9p433xm+NJ3ph3upfBIGmsuwHw387YV7Q/F+6BSpGCVjYCqQw6rznNA8PVVLySrAWsv0hQtFioQb6E1YsauiA==";tag="web-bot-auth"',
            $headers['Signature-Input'],
        );
        self::assertSame(
            'sig2=:CGokAoY/FrPpyuzTe1Fb2kLTAH9Idw6qSFd1+D77r1firsMRCxeuLu5e6O+ek3zQgDMAzjiXtLVfqE00xnABCQ==:',
            $headers['Signature'],
        );
    }

    public function testTheDefaultCoversMethodAuthorityPathAndTheAgent(): void
    {
        $signer = new RequestSigner(new TestVectorKey(), 'https://shop.example/.well-known/http-message-signatures-directory', 300, static fn (): int => self::CREATED);

        $headers = $signer->sign('post', 'https://Partner.Example:8443/api/items?x=1');

        self::assertStringStartsWith(
            'sig1=("@method" "@authority" "@path" "signature-agent";key="sig1");created=1735689600;keyid=',
            $headers['Signature-Input'],
        );
        self::assertStringEndsWith(';expires=1735689900;tag="web-bot-auth"', $headers['Signature-Input']);

        $base = SignatureSerializer::signatureBase([
            '"@method"' => 'POST',
            '"@authority"' => 'partner.example:8443',
            '"@path"' => '/api/items',
            '"signature-agent";key="sig1"' => '"https://shop.example/.well-known/http-message-signatures-directory"',
        ], substr($headers['Signature-Input'], \strlen('sig1=')));

        self::assertTrue($this->verifies($headers['Signature'], $base));
    }

    public function testQueryTargetUriAndDefaultPortsAreSerialisedPerRfc9421(): void
    {
        $signer = new RequestSigner(new TestVectorKey(), 'https://shop.example', 60, static fn (): int => self::CREATED);

        $headers = $signer->sign('GET', 'https://partner.example:443', components: ['@authority', '@path', '@query', '@target-uri']);
        $base = SignatureSerializer::signatureBase([
            '"@authority"' => 'partner.example',
            '"@path"' => '/',
            '"@query"' => '?',
            '"@target-uri"' => 'https://partner.example:443',
            '"signature-agent";key="sig1"' => '"https://shop.example"',
        ], substr($headers['Signature-Input'], \strlen('sig1=')));

        self::assertTrue($this->verifies($headers['Signature'], $base));
    }

    /** During a rotation the newest key may not be valid yet; the next one signs. */
    public function testItSignsWithTheFirstKeyValidNow(): void
    {
        $next = (new SeedKeyProvider([['seed' => 'next-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx', 'not_before' => self::CREATED + 10]]))->getKeys()[0];
        $provider = new class ([$next, TestVectorKey::key()]) implements KeyProviderInterface {
            /** @param list<SigningKey> $keys */
            public function __construct(private readonly array $keys)
            {
            }

            public function getKeys(): array
            {
                return $this->keys;
            }
        };

        $headers = (new RequestSigner($provider, 'https://shop.example', 60, static fn (): int => self::CREATED))->sign('GET', 'https://partner.example/');

        self::assertStringContainsString('keyid="'.TestVectorKey::key()->kid().'"', $headers['Signature-Input']);
    }

    public function testWithoutASignatureAgentItRefusesToSign(): void
    {
        $signer = new RequestSigner(new TestVectorKey(), null);

        self::assertFalse($signer->isConfigured());
        $this->expectException(\LogicException::class);
        $signer->sign('GET', 'https://partner.example/');
    }

    public function testWithoutAUsableKeyItRefusesToSign(): void
    {
        $signer = new RequestSigner(new SeedKeyProvider([['seed' => 'old-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx', 'expires_at' => 100]]), 'https://shop.example', 60, static fn (): int => self::CREATED);

        self::assertFalse($signer->isConfigured());
        $this->expectException(\LogicException::class);
        $signer->sign('GET', 'https://partner.example/');
    }

    public function testAConfiguredSignerReportsSo(): void
    {
        self::assertTrue((new RequestSigner(new TestVectorKey(), 'https://shop.example'))->isConfigured());
    }

    /**
     * @return iterable<string, array{string, string, list<string>, string}>
     */
    public static function invalidInput(): iterable
    {
        yield 'http agent' => ['http://shop.example', 'https://partner.example/', ['@authority'], 'sig1'];
        yield 'relative agent' => ['/directory', 'https://partner.example/', ['@authority'], 'sig1'];
        yield 'relative target' => ['https://shop.example', '/foo', ['@authority'], 'sig1'];
        yield 'unknown component' => ['https://shop.example', 'https://partner.example/', ['content-type'], 'sig1'];
        yield 'bad label' => ['https://shop.example', 'https://partner.example/', ['@authority'], 'Sig 1'];
        yield 'non-ascii agent' => ['https://shöp.example', 'https://partner.example/', ['@authority'], 'sig1'];
    }

    /**
     * @param list<string> $components
     */
    #[DataProvider('invalidInput')]
    public function testInvalidInputIsRejected(string $agent, string $uri, array $components, string $label): void
    {
        $this->expectException(\InvalidArgumentException::class);

        (new RequestSigner(new TestVectorKey(), $agent))->sign('GET', $uri, $label, $components);
    }

    private function verifies(string $signatureHeader, string $base): bool
    {
        $signature = base64_decode(substr($signatureHeader, \strlen('sig1=:'), -1), true);
        self::assertIsString($signature);
        self::assertSame(\SODIUM_CRYPTO_SIGN_BYTES, \strlen($signature));

        return sodium_crypto_sign_verify_detached($signature, $base, TestVectorKey::key()->publicKey);
    }
}
