<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig <mail@ole-hartwig.eu>
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\SyliusWebBotAuth\Tests\Controller;

use Koh\SyliusAgentContracts\Context\AgentContext;
use Koh\SyliusAgentContracts\Http\AgentJsonResponder;
use Koh\SyliusWebBotAuth\Agent\WebBotAuthDescriptor;
use Koh\SyliusWebBotAuth\Controller\SignatureDirectoryController;
use Koh\SyliusWebBotAuth\Directory\SignatureDirectoryBuilder;
use Koh\SyliusWebBotAuth\Key\SeedKeyProvider;
use Koh\SyliusWebBotAuth\Signature\DirectoryResponseSigner;
use PHPUnit\Framework\TestCase;
use Sylius\Component\Core\Model\ChannelInterface;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpKernel\Exception\NotFoundHttpException;

final class SignatureDirectoryControllerTest extends TestCase
{
    public function testDirectoryIsServedUnderItsOwnMediaType(): void
    {
        $response = ($this->controller('seed-a-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx'))(new Request());

        self::assertSame(200, $response->getStatusCode());
        self::assertSame(
            SignatureDirectoryBuilder::CONTENT_TYPE.'; charset=utf-8',
            $response->headers->get('Content-Type'),
        );
    }

    /**
     * An empty key list is a stronger claim than "not configured": a verifier
     * reads it as "this origin has no valid keys". 404 is the honest answer.
     */
    public function testUnconfiguredShopReturns404RatherThanAnEmptyKeyList(): void
    {
        $this->expectException(NotFoundHttpException::class);

        ($this->controller(''))(new Request());
    }

    public function testDirectoryIsPubliclyCacheableAndCorsOpen(): void
    {
        $response = ($this->controller('seed-a-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx'))(new Request());

        self::assertTrue($response->headers->hasCacheControlDirective('public'));
        self::assertSame('*', $response->headers->get('Access-Control-Allow-Origin'));
    }

    public function testEndpointIsAnnouncedOnlyWhenKeysExist(): void
    {
        self::assertCount(1, iterator_to_array($this->descriptor('seed-a-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx')->getAgentEndpoints($this->context())));
        self::assertCount(0, iterator_to_array($this->descriptor('')->getAgentEndpoints($this->context())));
    }

    public function testAnnouncedPathMatchesTheRegisteredRoute(): void
    {
        $endpoints = iterator_to_array($this->descriptor('seed-a-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx')->getAgentEndpoints($this->context()));

        self::assertSame('/.well-known/http-message-signatures-directory', $endpoints[0]->path);
        self::assertSame(WebBotAuthDescriptor::PATH, $endpoints[0]->path);
    }

    /** The directory proves possession of the keys it lists (Appendix B.1). */
    public function testTheDirectoryResponseIsSignedWithItsKey(): void
    {
        $keys = new SeedKeyProvider([['seed' => 'seed-a-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx']]);
        $controller = new SignatureDirectoryController(new SignatureDirectoryBuilder($keys), new AgentJsonResponder(), new DirectoryResponseSigner($keys));

        $response = $controller(Request::create('https://Shop.Example.com/.well-known/http-message-signatures-directory'));

        $body = (string) $response->getContent();
        $digest = 'sha-256=:'.base64_encode(hash('sha256', $body, true)).':';
        self::assertSame($digest, $response->headers->get('Content-Digest'));

        $input = (string) $response->headers->get('Signature-Input');
        self::assertStringStartsWith('binding=("@authority";req "content-digest");created=', $input);
        self::assertStringEndsWith(';tag="http-message-signatures-directory"', $input);

        $base = "\"@authority\";req: shop.example.com\n\"content-digest\": ".$digest."\n\"@signature-params\": ".substr($input, \strlen('binding='));
        $signature = base64_decode(substr((string) $response->headers->get('Signature'), \strlen('binding=:'), -1), true);
        self::assertIsString($signature);
        self::assertTrue(sodium_crypto_sign_verify_detached($signature, $base, $keys->getKeys()[0]->publicKey));
    }

    /** A 304 has no body to digest; nothing is signed. */
    public function testANotModifiedAnswerIsNotSigned(): void
    {
        $keys = new SeedKeyProvider([['seed' => 'seed-a-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx']]);
        $controller = new SignatureDirectoryController(new SignatureDirectoryBuilder($keys), new AgentJsonResponder(), new DirectoryResponseSigner($keys));
        $etag = (string) $controller(new Request())->getEtag();

        $request = new Request();
        $request->headers->set('If-None-Match', $etag);
        $response = $controller($request);

        self::assertSame(304, $response->getStatusCode());
        self::assertFalse($response->headers->has('Signature'));
    }

    private function controller(string $seed): SignatureDirectoryController
    {
        return new SignatureDirectoryController($this->builder($seed), new AgentJsonResponder());
    }

    private function descriptor(string $seed): WebBotAuthDescriptor
    {
        return new WebBotAuthDescriptor($this->builder($seed));
    }

    private function builder(string $seed): SignatureDirectoryBuilder
    {
        return new SignatureDirectoryBuilder(new SeedKeyProvider([['seed' => $seed]]));
    }

    private function context(): AgentContext
    {
        $channel = $this->createMock(ChannelInterface::class);
        $channel->method('getCode')->willReturn('WEB_DE');

        return new AgentContext($channel, 'https://shop.example.com', 'de_DE', ['de_DE']);
    }
}
