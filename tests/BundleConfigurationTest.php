<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig <mail@ole-hartwig.eu>
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\SyliusWebBotAuth\Tests;

use Koh\SyliusWebBotAuth\KohSyliusWebBotAuthBundle;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Config\Definition\Exception\InvalidConfigurationException;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\DependencyInjection\Extension\ExtensionInterface;
use Symfony\Component\DependencyInjection\ParameterBag\EnvPlaceholderParameterBag;
use Symfony\Component\DependencyInjection\ParameterBag\ParameterBag;

/**
 * The configuration here decides which signing identity the shop publishes.
 * The failure that matters is quiet: a deployment with the seed environment
 * variable unset would otherwise derive a key from the empty string and publish
 * it, which is a predictable identity anyone could reproduce and sign as.
 */
#[CoversClass(KohSyliusWebBotAuthBundle::class)]
final class BundleConfigurationTest extends TestCase
{
    private const SEED = 'an-example-seed-of-at-least-32-bytes';

    public function testAKeyWithAnEmptySeedIsNotPublished(): void
    {
        // An unset environment variable resolves to the empty string. Deriving a
        // key from it produces the same key in every shop that has the same gap,
        // so the entry is dropped rather than published.
        $parameters = $this->parameters(['keys' => [['seed' => '']]]);

        self::assertSame([], $parameters['koh_web_bot_auth.keys']);
    }

    public function testAnEmptySeedIsDroppedWithoutDiscardingTheUsableKeys(): void
    {
        // A rotation lists two keys. One unset seed must not take the working
        // key down with it, nor silently promote itself into the directory.
        $parameters = $this->parameters(['keys' => [
            ['seed' => self::SEED],
            ['seed' => ''],
        ]]);

        self::assertCount(1, $parameters['koh_web_bot_auth.keys']);
        self::assertSame(self::SEED, $parameters['koh_web_bot_auth.keys'][0]['seed']);
    }

    public function testAConfiguredKeyIsPublishedWithItsValidityWindow(): void
    {
        $parameters = $this->parameters(['keys' => [[
            'seed' => self::SEED,
            'not_before' => 1750000000,
            'expires_at' => 1760000000,
        ]]]);

        $key = $parameters['koh_web_bot_auth.keys'][0];

        self::assertSame(self::SEED, $key['seed']);
        self::assertSame(1750000000, $key['not_before']);
        self::assertSame(1760000000, $key['expires_at']);
    }

    public function testAKeyWithoutAValidityWindowIsUnbounded(): void
    {
        $key = $this->parameters(['keys' => [['seed' => self::SEED]]])['koh_web_bot_auth.keys'][0];

        self::assertNull($key['not_before']);
        self::assertNull($key['expires_at']);
    }

    public function testAShortLiteralSeedFailsTheBuild(): void
    {
        foreach (['changeme', 'a', str_repeat('a', 31)] as $seed) {
            try {
                $this->parameters(['keys' => [['seed' => $seed]]]);
                self::fail(\sprintf('Expected a seed of %d bytes to be refused.', \strlen($seed)));
            } catch (\InvalidArgumentException $exception) {
                self::assertStringContainsString('at least 32 bytes', $exception->getMessage());
                self::assertStringContainsString('random_bytes(32)', $exception->getMessage());
            }
        }
    }

    public function testASeedFromTheEnvironmentIsLeftForRuntime(): void
    {
        // Its length is unknown while the container is built; SeedKeyProvider
        // checks the value.
        $builder = new ContainerBuilder(new EnvPlaceholderParameterBag([
            'kernel.environment' => 'test',
            'kernel.debug' => true,
            'kernel.build_dir' => sys_get_temp_dir(),
            'kernel.project_dir' => \dirname(__DIR__),
        ]));
        $seed = $builder->getParameterBag()->resolveValue('%env(SEED)%');
        $this->extension()->load([['keys' => [['seed' => $seed]]]], $builder);

        $keys = $builder->getParameter('koh_web_bot_auth.keys');
        self::assertIsArray($keys);
        self::assertCount(1, $keys);
    }

    public function testAKeyWithoutASeedIsRejectedOutright(): void
    {
        // Distinct from the empty-seed case: a missing key fails the build, so a
        // typo in the config is loud rather than silently unsigned.
        $this->expectException(InvalidConfigurationException::class);

        $this->parameters(['keys' => [['not_before' => 1750000000]]]);
    }

    public function testNoKeysArePublishedByDefault(): void
    {
        // Installing the bundle must not make the shop claim a bot identity.
        self::assertSame([], $this->parameters()['koh_web_bot_auth.keys']);
    }

    public function testThePurposeDefaultsToRag(): void
    {
        self::assertSame(['rag'], $this->parameters()['koh_web_bot_auth.purposes']);
    }

    public function testPurposesCanBeDeclaredExplicitly(): void
    {
        // The declared purpose is what a verifier reads to decide whether the
        // signature is being used for something it is willing to accept.
        $parameters = $this->parameters(['purposes' => ['rag', 'search']]);

        self::assertSame(['rag', 'search'], $parameters['koh_web_bot_auth.purposes']);
    }

    public function testTheRequestSignerIsUnconfiguredByDefault(): void
    {
        $parameters = $this->parameters();

        self::assertNull($parameters['koh_web_bot_auth.signature_agent']);
        self::assertSame(300, $parameters['koh_web_bot_auth.signature_ttl']);
    }

    public function testTheSignatureAgentAndLifetimeAreConfigurable(): void
    {
        $parameters = $this->parameters(['signature_agent' => 'https://shop.example/.well-known/http-message-signatures-directory', 'signature_ttl' => 600]);

        self::assertSame('https://shop.example/.well-known/http-message-signatures-directory', $parameters['koh_web_bot_auth.signature_agent']);
        self::assertSame(600, $parameters['koh_web_bot_auth.signature_ttl']);
    }

    public function testASignatureLifetimeBeyondADayIsRejected(): void
    {
        // The draft recommends expires no more than 24 hours after created.
        $this->expectException(InvalidConfigurationException::class);

        $this->parameters(['signature_ttl' => 86401]);
    }

    public function testTheExtensionAliasIsStable(): void
    {
        // Operators write this key in config/packages; renaming it discards
        // their key configuration and the shop publishes an empty directory.
        self::assertSame('koh_web_bot_auth', $this->extension()->getAlias());
    }

    public function testTheBundlePathIsThePackageRootSoConfigResolves(): void
    {
        $bundle = new KohSyliusWebBotAuthBundle();

        self::assertDirectoryExists($bundle->getPath() . '/config');
        self::assertFileExists($bundle->getPath() . '/composer.json');
    }

    // --- helpers -------------------------------------------------------------

    /**
     * @param array<string, mixed> $config
     *
     * @return array<string, mixed>
     */
    private function parameters(array $config = []): array
    {
        $builder = $this->containerBuilder();
        $this->extension()->load([$config], $builder);

        return $builder->getParameterBag()->all();
    }

    private function extension(): ExtensionInterface
    {
        $extension = (new KohSyliusWebBotAuthBundle())->getContainerExtension();
        self::assertInstanceOf(ExtensionInterface::class, $extension);

        return $extension;
    }

    private function containerBuilder(): ContainerBuilder
    {
        return new ContainerBuilder(new ParameterBag([
            'kernel.environment' => 'test',
            'kernel.debug' => true,
            'kernel.build_dir' => sys_get_temp_dir(),
            'kernel.project_dir' => \dirname(__DIR__),
        ]));
    }
}
