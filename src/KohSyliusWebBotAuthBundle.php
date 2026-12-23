<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig <mail@ole-hartwig.eu>
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\SyliusWebBotAuth;

use Koh\SyliusWebBotAuth\Key\SeedKeyProvider;
use Symfony\Component\Config\Definition\Configurator\DefinitionConfigurator;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\DependencyInjection\Loader\Configurator\ContainerConfigurator;
use Symfony\Component\HttpKernel\Bundle\AbstractBundle;

/**
 * Publishes the Web Bot Auth key directory.
 */
final class KohSyliusWebBotAuthBundle extends AbstractBundle
{
    protected string $extensionAlias = 'koh_web_bot_auth';

    /** config/ sits at the package root, not under src/. */
    public function getPath(): string
    {
        return \dirname(__DIR__);
    }

    public function configure(DefinitionConfigurator $definition): void
    {
        $definition->rootNode()
            ->children()
                ->arrayNode('purposes')
                    ->info('Declared use of the signed requests, e.g. rag.')
                    ->scalarPrototype()->end()
                    ->defaultValue(['rag'])
                ->end()
                ->scalarNode('signature_agent')
                    ->info('https URL of this shop\'s key directory, e.g. https://shop.example/.well-known/http-message-signatures-directory. Sent as Signature-Agent on signed outbound requests; without it RequestSigner refuses to sign.')
                    ->defaultNull()
                ->end()
                ->integerNode('signature_ttl')
                    ->info('Seconds an outbound request signature stays valid (expires - created). The draft recommends at most 24 hours; keep it short.')
                    ->min(1)
                    ->max(86400)
                    ->defaultValue(300)
                ->end()
                ->arrayNode('keys')
                    ->info('Signing keys, newest first. List the outgoing and the incoming key during a rotation.')
                    ->arrayPrototype()
                        ->children()
                            ->scalarNode('seed')
                                ->isRequired()
                                ->info('Secret seed, at least 32 bytes: base64 of 32 random bytes. Use a dedicated secret — never APP_SECRET.')
                            ->end()
                            ->integerNode('not_before')
                                ->defaultNull()
                                ->info('Unix seconds.')
                            ->end()
                            ->integerNode('expires_at')->defaultNull()->end()
                        ->end()
                    ->end()
                    ->defaultValue([])
                ->end()
            ->end();
    }

    /**
     * @param array<mixed> $config
     */
    public function loadExtension(array $config, ContainerConfigurator $container, ContainerBuilder $builder): void
    {
        // Drop entries whose seed resolves to an empty string. Without this a
        // shop with the env var unset publishes a key derived from '' — a
        // predictable identity anyone could impersonate.
        $keys = [];
        foreach ($config['keys'] ?? [] as $key) {
            $seed = \is_array($key) ? (string) ($key['seed'] ?? '') : '';
            if ('' === $seed) {
                continue;
            }

            // An environment variable has no value yet; SeedKeyProvider checks
            // it when it derives the key.
            $usedEnvs = [];
            $builder->resolveEnvPlaceholders($seed, null, $usedEnvs);
            if ([] === $usedEnvs) {
                SeedKeyProvider::assertSeedLength($seed);
            }
            $keys[] = $key;
        }

        $builder->setParameter('koh_web_bot_auth.keys', $keys);
        $builder->setParameter('koh_web_bot_auth.purposes', $config['purposes'] ?? ['rag']);
        $signatureAgent = $config['signature_agent'] ?? null;
        $builder->setParameter('koh_web_bot_auth.signature_agent', \is_string($signatureAgent) && '' !== $signatureAgent ? $signatureAgent : null);
        $builder->setParameter('koh_web_bot_auth.signature_ttl', (int) ($config['signature_ttl'] ?? 300));

        $container->import('../config/services.php');
    }
}
