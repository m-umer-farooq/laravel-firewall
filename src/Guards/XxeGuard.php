<?php

namespace Shieldwall\Firewall\Guards;

use Illuminate\Http\Request;
use Illuminate\Support\Str;
use Shieldwall\Firewall\Support\Settings;
use Shieldwall\Firewall\Support\Violation;

/**
 * XML external entity (XXE) attacks. Scans form/JSON input like the other
 * attack guards, and the raw body of XML requests, which Laravel doesn't parse.
 */
class XxeGuard extends PatternGuard
{
    public function key(): string
    {
        return 'xxe';
    }

    public function label(): string
    {
        return 'XML external entities (XXE)';
    }

    protected function patterns(): array
    {
        return [
            '/<!ENTITY\s+(?:%\s*)?[\w.-]+\s+(?:SYSTEM|PUBLIC)\b/i' => 'External entity declaration',
            '/<!DOCTYPE[^>]*\[\s*<!ENTITY/is' => 'Inline DTD with entities',
            '/<!DOCTYPE[^>]+(?:SYSTEM|PUBLIC)\s+["\'][^"\']*(?:https?|file|ftp|php|expect|jar|netdoc|gopher):/i' => 'External DTD',
            '/<xi:include\b|xmlns:xi\s*=\s*["\']http:\/\/www\.w3\.org\/2001\/XInclude/i' => 'XInclude',
            '/<!ENTITY\s+[\w.-]+\s+["\'](?:&[\w.-]+;){5,}/i' => 'Entity expansion (billion laughs)',
        ];
    }

    public function check(Request $request, Settings $settings): ?Violation
    {
        if ($violation = parent::check($request, $settings)) {
            return $violation;
        }

        $type = strtolower((string) $request->headers->get('Content-Type', ''));
        $body = substr((string) $request->getContent(), 0, (int) $settings->get('inputs.max_length', 65536));

        if (! str_contains($type, 'xml') && ! preg_match('/^\s*<(?:\?xml|!DOCTYPE)/i', $body)) {
            return null;
        }

        foreach ($this->patterns() as $regex => $description) {
            if (preg_match($regex, $body)) {
                return new Violation(
                    type: $this->key(),
                    description: $description,
                    field: '(xml body)',
                    payload: Str::limit($body, 1000),
                );
            }
        }

        return null;
    }
}
