<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig <mail@ole-hartwig.eu>
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\SyliusWebBotAuth\Signature;

use Koh\SyliusWebBotAuth\Key\KeyProviderInterface;
use Koh\SyliusWebBotAuth\Key\SigningKey;

/**
 * Signs an outgoing request as this shop's agent
 * (draft-ietf-webbotauth-httpsig-protocol-01 §5.2, RFC 9421, Ed25519).
 *
 * The result is the three header fields to add to the request:
 * `Signature-Agent` in the dictionary form signers must send, and
 * `Signature-Input` / `Signature` under the same label. The Signature-Agent
 * member is always a covered component, `tag` is `web-bot-auth`, and every
 * signature carries `created` and `expires`.
 *
 * By default the signature covers `@method`, `@authority` and `@path` — not
 * just `@authority`, which the draft allows but warns is replayable against
 * any path of that origin until it expires.
 *
 * Plug it into whichever HTTP client makes the outbound call, e.g. with
 * Symfony HttpClient: `$client->request($method, $url, ['headers' =>
 * $signer->sign($method, $url)])`.
 */
final class RequestSigner
{
    public const TAG = 'web-bot-auth';

    /** @var list<string> */
    public const DEFAULT_COMPONENTS = ['@method', '@authority', '@path'];

    private const SUPPORTED_COMPONENTS = ['@method', '@authority', '@path', '@query', '@target-uri'];

    /** @var \Closure(): int */
    private readonly \Closure $clock;

    /**
     * @param ?string            $signatureAgent https URL of this shop's key directory, announced in Signature-Agent; null leaves the signer unconfigured
     * @param int                $ttl            seconds between created and expires; the draft recommends no more than 24 hours
     * @param (\Closure(): int)|null $clock     unix seconds; defaults to time()
     */
    public function __construct(
        private readonly KeyProviderInterface $keyProvider,
        private readonly ?string $signatureAgent,
        private readonly int $ttl = 300,
        ?\Closure $clock = null,
    ) {
        $this->clock = $clock ?? static fn (): int => time();
    }

    /**
     * Whether sign() can succeed right now: a directory URL is configured and
     * at least one key with its secret half is inside its validity window.
     */
    public function isConfigured(): bool
    {
        return null !== $this->signatureAgent && '' !== $this->signatureAgent && null !== $this->currentKey(($this->clock)());
    }

    /**
     * @param list<string> $components covered derived components; Signature-Agent is always added
     *
     * @return array{Signature-Agent: string, Signature-Input: string, Signature: string}
     */
    public function sign(
        string $method,
        string $uri,
        string $label = 'sig1',
        array $components = self::DEFAULT_COMPONENTS,
        ?string $nonce = null,
    ): array {
        if (null === $this->signatureAgent || '' === $this->signatureAgent) {
            throw new \LogicException('No signature agent is configured (koh_web_bot_auth.signature_agent).');
        }
        self::assertHttpsUrl($this->signatureAgent);
        if (1 !== preg_match('/^[a-z*][a-z0-9_\-.*]*$/', $label)) {
            throw new \InvalidArgumentException('A signature label must be a structured-field key.');
        }

        $now = ($this->clock)();
        $key = $this->currentKey($now);
        if (null === $key) {
            throw new \LogicException('No signing key with a secret half is valid now.');
        }

        $parts = parse_url($uri);
        if (false === $parts || !isset($parts['scheme'], $parts['host'])) {
            throw new \InvalidArgumentException('The request URI must be absolute.');
        }

        $agentMember = SignatureSerializer::string($this->signatureAgent);
        $lines = [];
        $identifiers = [];
        foreach ($components as $component) {
            if (!\in_array($component, self::SUPPORTED_COMPONENTS, true)) {
                throw new \InvalidArgumentException(\sprintf('Unsupported covered component "%s".', $component));
            }
            $identifier = SignatureSerializer::string($component);
            $identifiers[] = $identifier;
            $lines[$identifier] = match ($component) {
                '@method' => strtoupper($method),
                '@authority' => SignatureSerializer::authority($parts['host'], $parts['port'] ?? null, $parts['scheme']),
                '@path' => '' === ($parts['path'] ?? '') ? '/' : $parts['path'],
                '@query' => '?'.($parts['query'] ?? ''),
                '@target-uri' => $uri,
            };
        }

        $agentIdentifier = '"signature-agent";key='.SignatureSerializer::string($label);
        $identifiers[] = $agentIdentifier;
        $lines[$agentIdentifier] = $agentMember;

        $parameters = [
            'created' => $now,
            'keyid' => $key->kid(),
            'alg' => 'ed25519',
            'expires' => $now + $this->ttl,
        ];
        if (null !== $nonce) {
            $parameters['nonce'] = $nonce;
        }
        $parameters['tag'] = self::TAG;

        $signatureParams = SignatureSerializer::signatureParams($identifiers, $parameters);
        $signature = $key->sign(SignatureSerializer::signatureBase($lines, $signatureParams));

        return [
            'Signature-Agent' => $label.'='.$agentMember,
            'Signature-Input' => $label.'='.$signatureParams,
            'Signature' => $label.'='.SignatureSerializer::binary($signature),
        ];
    }

    /** The first key, in the provider's newest-first order, that may sign at $now. */
    private function currentKey(int $now): ?SigningKey
    {
        foreach ($this->keyProvider->getKeys() as $key) {
            if ($key->canSignAt($now)) {
                return $key;
            }
        }

        return null;
    }

    /** Signature-Agent members must be absolute https URIs (§5.2.1). */
    private static function assertHttpsUrl(string $url): void
    {
        $parts = parse_url($url);
        if (false === $parts || 'https' !== strtolower($parts['scheme'] ?? '') || '' === ($parts['host'] ?? '')) {
            throw new \InvalidArgumentException('The signature agent must be an absolute https URL.');
        }
    }
}
