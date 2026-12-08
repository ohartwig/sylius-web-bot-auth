<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig <mail@ole-hartwig.eu>
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\SyliusWebBotAuth\Controller;

use Koh\SyliusAgentContracts\Http\AgentJsonResponder;
use Koh\SyliusWebBotAuth\Directory\SignatureDirectoryBuilder;
use Koh\SyliusWebBotAuth\Signature\DirectoryResponseSigner;
use Koh\SyliusWebBotAuth\Signature\SignatureSerializer;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Exception\NotFoundHttpException;

/**
 * Serves /.well-known/http-message-signatures-directory, signed with the keys
 * it lists (draft-ietf-webbotauth-httpsig-protocol-01 Appendix B.1).
 */
final class SignatureDirectoryController
{
    public function __construct(
        private readonly SignatureDirectoryBuilder $builder,
        private readonly AgentJsonResponder $responder,
        private readonly ?DirectoryResponseSigner $signer = null,
    ) {
    }

    public function __invoke(Request $request): Response
    {
        // An empty directory is worse than none: a verifier reads it as "this
        // origin has no valid keys" rather than "not configured yet".
        if (!$this->builder->hasKeys()) {
            throw new NotFoundHttpException('No Web Bot Auth signing keys are configured.');
        }

        $response = $this->responder->respond(
            $this->builder->build(),
            SignatureDirectoryBuilder::CONTENT_TYPE,
            request: $request,
        );

        // A 304 carries no body to digest; the client's cached copy keeps the
        // signatures it was served with.
        if (null !== $this->signer && Response::HTTP_OK === $response->getStatusCode()) {
            $port = $request->getPort();
            $authority = SignatureSerializer::authority(
                $request->getHost(),
                null === $port ? null : (int) $port,
                $request->getScheme(),
            );
            foreach ($this->signer->headers($authority, (string) $response->getContent()) as $name => $value) {
                $response->headers->set($name, $value);
            }
        }

        return $response;
    }
}
