<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig <mail@ole-hartwig.eu>
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\SyliusWebBotAuth\Signature;

use Koh\SyliusWebBotAuth\Key\KeyProviderInterface;

/**
 * Signs the key directory response with the keys it publishes — the
 * possession proof of draft-ietf-webbotauth-httpsig-protocol-01 Appendix B.1.
 *
 * One signature per key that can sign now, each covering `@authority` of the
 * request that fetched the directory (`req` flag), so the key set cannot be
 * re-served under another origin, and `content-digest` over the body, so the
 * key set cannot be swapped under a captured signature. `tag` is
 * `http-message-signatures-directory`.
 *
 * The directory is cached publicly (max-age plus stale-while-revalidate), so
 * the signatures stay valid well beyond that: a cached copy whose proof has
 * expired is a directory a verifier must reject.
 */
final class DirectoryResponseSigner
{
    public const TAG = 'http-message-signatures-directory';

    /** @var \Closure(): int */
    private readonly \Closure $clock;

    /**
     * @param int                    $ttl   seconds between created and expires
     * @param (\Closure(): int)|null $clock unix seconds; defaults to time()
     */
    public function __construct(
        private readonly KeyProviderInterface $keyProvider,
        private readonly int $ttl = 7 * 86400,
        ?\Closure $clock = null,
    ) {
        $this->clock = $clock ?? static fn (): int => time();
    }

    /**
     * @param string $authority the request's `@authority` (see SignatureSerializer::authority())
     * @param string $body      the exact response body bytes
     *
     * @return array<string, string> header fields to add; empty when no key can sign
     */
    public function headers(string $authority, string $body): array
    {
        $now = ($this->clock)();
        $digest = 'sha-256='.SignatureSerializer::binary(hash('sha256', $body, true));

        $inputs = [];
        $signatures = [];
        foreach ($this->keyProvider->getKeys() as $key) {
            if (!$key->canSignAt($now)) {
                continue;
            }

            $label = [] === $inputs ? 'binding' : 'binding-'.(\count($inputs) + 1);
            $signatureParams = SignatureSerializer::signatureParams(
                ['"@authority";req', '"content-digest"'],
                [
                    'created' => $now,
                    'expires' => $now + $this->ttl,
                    'keyid' => $key->kid(),
                    'tag' => self::TAG,
                ],
            );
            $base = SignatureSerializer::signatureBase(
                ['"@authority";req' => strtolower($authority), '"content-digest"' => $digest],
                $signatureParams,
            );

            $inputs[] = $label.'='.$signatureParams;
            $signatures[] = $label.'='.SignatureSerializer::binary($key->sign($base));
        }

        if ([] === $inputs) {
            return [];
        }

        return [
            'Content-Digest' => $digest,
            'Signature-Input' => implode(', ', $inputs),
            'Signature' => implode(', ', $signatures),
        ];
    }
}
