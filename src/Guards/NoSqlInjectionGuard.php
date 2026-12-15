<?php

namespace Shieldwall\Firewall\Guards;

use Illuminate\Http\Request;
use Shieldwall\Firewall\Support\Settings;
use Shieldwall\Firewall\Support\Violation;

/**
 * NoSQL (MongoDB-style) operator injection, e.g. user[$ne]=1 or a JSON body
 * like {"password": {"$gt": ""}}. Operator names arrive as array keys, which
 * PatternGuard scans as "(key)" fields.
 */
class NoSqlInjectionGuard extends PatternGuard
{
    public function key(): string
    {
        return 'nosql';
    }

    public function label(): string
    {
        return 'NoSQL injection';
    }

    protected function patterns(): array
    {
        return [
            '/^\$(?:ne|eq|gt|gte|lt|lte|in|nin|regex|where|exists|expr|or|and|nor|not|elemMatch|function|accumulator|lookup|jsonSchema|text|type|size|all|mod)$/' => 'NoSQL query operator',
            '/[{,]\s*["\']?\$(?:ne|gt|gte|lt|lte|nin|regex|where|expr|function|accumulator)["\']?\s*:/' => 'NoSQL operator in JSON string',
            '/\$where\b.{0,40}(?:function|this\.|sleep\s*\(|return\b)/is' => 'NoSQL $where JavaScript',
            '/\b(?:db\.\w+\.(?:find|drop|remove|insert|update)\s*\(|this\.(?:password|constructor)\b)/i' => 'NoSQL JavaScript injection',
        ];
    }

    public function check(Request $request, Settings $settings): ?Violation
    {
        if ($violation = parent::check($request, $settings)) {
            return $violation;
        }

        // Operator keys are checked even inside ignored fields: the classic
        // login bypass is password[$ne]=x, and "password" is ignored by default.
        $data = [$request->query->all(), $request->isJson() ? $request->json()->all() : $request->request->all()];

        return $this->scanKeys($data, '');
    }

    protected function scanKeys(array $data, string $prefix, int $depth = 0): ?Violation
    {
        if ($depth > 16) {
            return null;
        }

        foreach ($data as $key => $value) {
            $name = $prefix === '' ? (string) $key : $prefix.'.'.$key;

            if (is_string($key) && preg_match('/^\$[A-Za-z]+$/', $key) && preg_match(array_key_first($this->patterns()), $key)) {
                return new Violation($this->key(), 'NoSQL query operator', $name, $key);
            }

            if (is_array($value) && $violation = $this->scanKeys($value, $depth === 0 ? '' : $name, $depth + 1)) {
                return $violation;
            }
        }

        return null;
    }
}
