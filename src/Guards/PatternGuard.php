<?php

namespace Shieldwall\Firewall\Guards;

use Illuminate\Http\Request;
use Illuminate\Support\Str;
use Shieldwall\Firewall\Support\Settings;
use Shieldwall\Firewall\Support\Violation;

/**
 * Base class for guards that match regular expressions against request
 * input: query string, form / JSON body (keys and values) and the path.
 */
abstract class PatternGuard implements Guard
{
    /**
     * @return array<string, string> regex => description
     */
    abstract protected function patterns(): array;

    public function check(Request $request, Settings $settings): ?Violation
    {
        foreach (static::inputs($request, $settings) as [$field, $value]) {
            $normalized = $this->normalize($value);

            foreach ($this->patterns() as $regex => $description) {
                if (preg_match($regex, $normalized)) {
                    return new Violation(
                        type: $this->key(),
                        description: $description,
                        field: $field,
                        payload: Str::limit($value, 1000),
                    );
                }
            }
        }

        return null;
    }

    protected function normalize(string $value): string
    {
        // Undo common evasion: double URL-encoding and HTML entities.
        for ($i = 0; $i < 2 && str_contains($value, '%'); $i++) {
            $value = rawurldecode($value);
        }

        return html_entity_decode($value, ENT_QUOTES | ENT_HTML5, 'UTF-8');
    }

    /**
     * Flattened list of [field, value] pairs to scan, computed once per request.
     *
     * @return array<int, array{0: string, 1: string}>
     */
    public static function inputs(Request $request, Settings $settings): array
    {
        if ($request->attributes->has('firewall.inputs')) {
            return $request->attributes->get('firewall.inputs');
        }

        $except = $settings->get('inputs.except', []);
        $max = (int) $settings->get('inputs.max_length', 65536);
        $items = [];

        $path = rawurldecode($request->getPathInfo());
        if ($path !== '/') {
            $items[] = ['(path)', $path];
        }

        $walk = function (array $data, string $prefix = '') use (&$walk, &$items, $except, $max) {
            foreach ($data as $key => $value) {
                $name = $prefix === '' ? (string) $key : $prefix.'.'.$key;

                if (static::isExcepted($name, $except)) {
                    continue;
                }

                if (is_string($key) && ! ctype_alnum(str_replace(['_', '-', '.'], '', $key))) {
                    $items[] = [$name.' (key)', $key];
                }

                if (is_array($value)) {
                    $walk($value, $name);
                } elseif (is_scalar($value) && ! is_bool($value)) {
                    $value = (string) $value;

                    if ($value !== '' && ! is_numeric($value)) {
                        $items[] = [$name, strlen($value) > $max ? substr($value, 0, $max) : $value];
                    }
                }
            }
        };

        $walk($request->query->all());
        $walk($request->isJson() ? $request->json()->all() : $request->request->all());

        if ($settings->get('inputs.scan_headers', true)) {
            foreach (['User-Agent', 'Referer'] as $header) {
                $value = (string) $request->headers->get($header, '');

                if ($value !== '') {
                    $items[] = ["header:{$header}", substr($value, 0, $max)];
                }
            }
        }

        if ($settings->get('inputs.scan_cookies', false)) {
            foreach ($request->cookies->all() as $name => $value) {
                if (is_string($value) && $value !== '' && ! static::isExcepted((string) $name, $except)) {
                    $items[] = ["cookie:{$name}", substr($value, 0, $max)];
                }
            }
        }

        $request->attributes->set('firewall.inputs', $items);

        return $items;
    }

    protected static function isExcepted(string $name, array $except): bool
    {
        $last = Str::afterLast($name, '.');

        foreach ($except as $pattern) {
            if (Str::is($pattern, $name) || Str::is($pattern, $last)) {
                return true;
            }
        }

        return false;
    }
}
