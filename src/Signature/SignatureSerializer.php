<?php

// SPDX-FileCopyrightText: 2026 Kai Ole Hartwig <mail@ole-hartwig.eu>
// SPDX-License-Identifier: MIT

declare(strict_types=1);

namespace Koh\SyliusWebBotAuth\Signature;

/**
 * The few Structured Field (RFC 9651) and HTTP Message Signatures (RFC 9421)
 * serialisations the signers need, kept in one place so the signature base
 * and the Signature-Input header are built from the same string.
 *
 * @internal
 */
final class SignatureSerializer
{
    /**
     * RFC 9421 §2.3: the inner list of covered components plus its parameters,
     * which is both the `@signature-params` line and the Signature-Input
     * member value.
     *
     * @param list<string>          $components already serialised component identifiers, e.g. `"@authority"`
     * @param array<string, int|string> $parameters in emission order
     */
    public static function signatureParams(array $components, array $parameters): string
    {
        $value = '('.implode(' ', $components).')';
        foreach ($parameters as $name => $parameter) {
            $value .= ';'.$name.'='.(\is_int($parameter) ? (string) $parameter : self::string($parameter));
        }

        return $value;
    }

    /**
     * RFC 9421 §2.5: one line per covered component, then the
     * `@signature-params` line, joined by LF with no trailing newline.
     *
     * @param array<string, string> $lines component identifier => component value
     */
    public static function signatureBase(array $lines, string $signatureParams): string
    {
        $base = [];
        foreach ($lines as $identifier => $value) {
            $base[] = $identifier.': '.$value;
        }
        $base[] = '"@signature-params": '.$signatureParams;

        return implode("\n", $base);
    }

    /**
     * RFC 9651 §4.1.6 sf-string. Only printable ASCII is representable; a
     * value outside it is a configuration error, not something to escape away.
     */
    public static function string(string $value): string
    {
        if (1 !== preg_match('/^[\x20-\x7E]*$/', $value)) {
            throw new \InvalidArgumentException('A structured-field string may only contain printable ASCII.');
        }

        return '"'.addcslashes($value, '"\\').'"';
    }

    /** RFC 9651 §4.1.8 sf-binary. */
    public static function binary(string $raw): string
    {
        return ':'.base64_encode($raw).':';
    }

    /**
     * RFC 9421 §2.2.3 `@authority`: host in lower case, the port only when it
     * is not the scheme's default.
     */
    public static function authority(string $host, ?int $port = null, string $scheme = 'https'): string
    {
        $authority = strtolower($host);
        $default = 'http' === strtolower($scheme) ? 80 : 443;
        if (null !== $port && $port !== $default) {
            $authority .= ':'.$port;
        }

        return $authority;
    }
}
