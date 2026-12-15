<?php

namespace Shieldwall\Firewall\Support;

use Illuminate\Http\Request;
use Illuminate\Support\Str;
use Symfony\Component\HttpFoundation\Cookie;
use Symfony\Component\HttpFoundation\Response;

/**
 * Proof-of-work browser challenge, used instead of a hard block for
 * suspicious-but-maybe-human traffic. The browser has to find a counter
 * whose SHA-256(nonce + counter) starts with N zero bits. Real browsers
 * solve it in about a second; scripted floods pay that cost per IP.
 *
 * A solved challenge sets a signed clearance cookie bound to the IP and
 * user agent. The cookie is read straight from the Cookie header, so it
 * works whether or not Laravel's EncryptCookies middleware ran first.
 */
class Challenge
{
    public function __construct(protected Settings $settings) {}

    public function enabled(): bool
    {
        return $this->settings->enabled('challenge.enabled');
    }

    public function challengesEveryone(): bool
    {
        return $this->enabled() && $this->settings->enabled('challenge.under_attack');
    }

    /**
     * Whether a violation of this type gets a challenge instead of a block.
     */
    public function appliesTo(Violation $violation): bool
    {
        return $this->enabled()
            && in_array($violation->type, (array) $this->settings->get('challenge.guards', []), true);
    }

    /**
     * Only page loads can be challenged: an API client or a form post
     * can't run the JavaScript and replay itself afterwards.
     */
    public function canChallenge(Request $request): bool
    {
        return $request->isMethod('GET') && ! $request->expectsJson() && ! $request->ajax();
    }

    /**
     * The POST that submits a solution: it must get through the very guards
     * that challenge, or nobody could ever pass.
     */
    public function isVerifyRequest(Request $request): bool
    {
        return $request->isMethod('POST') && $request->is($this->path());
    }

    public function path(): string
    {
        return trim((string) config('firewall.challenge.path', '_firewall/challenge'), '/');
    }

    public function cookieName(): string
    {
        return (string) config('firewall.challenge.cookie', 'firewall_clearance');
    }

    public function difficulty(): int
    {
        return max(8, min(28, (int) $this->settings->get('challenge.difficulty', 18)));
    }

    /**
     * @return array{nonce: string, difficulty: int, expires: int, signature: string}
     */
    public function issue(Request $request): array
    {
        $nonce = bin2hex(random_bytes(16));
        $difficulty = $this->difficulty();
        $expires = time() + 600;

        return [
            'nonce' => $nonce,
            'difficulty' => $difficulty,
            'expires' => $expires,
            'signature' => $this->sign("challenge|{$nonce}|{$difficulty}|{$expires}|".$this->fingerprint($request)),
        ];
    }

    public function response(Request $request): Response
    {
        $challenge = $this->issue($request);

        $view = (string) config('firewall.challenge.view', 'firewall::challenge');

        return response()->view($view, [
            'challenge' => $challenge,
            'action' => url($this->path()),
            'redirect' => $request->getRequestUri(),
        ], 403, [
            'Cache-Control' => 'no-store, private',
            'X-Robots-Tag' => 'noindex',
        ]);
    }

    /**
     * Check a submitted solution. Returns null when valid, or the reason it
     * was rejected.
     */
    public function verify(Request $request): ?string
    {
        $nonce = (string) $request->input('nonce');
        $difficulty = (int) $request->input('difficulty');
        $expires = (int) $request->input('expires');
        $counter = (string) $request->input('counter');

        if (! preg_match('/^[a-f0-9]{32}$/', $nonce) || ! ctype_digit($counter) || strlen($counter) > 12) {
            return 'Malformed challenge response.';
        }

        $expected = $this->sign("challenge|{$nonce}|{$difficulty}|{$expires}|".$this->fingerprint($request));

        if (! hash_equals($expected, (string) $request->input('signature'))) {
            return 'Invalid challenge signature.';
        }

        if ($expires < time()) {
            return 'Challenge expired.';
        }

        if ($difficulty < $this->difficulty()) {
            return 'Challenge difficulty too low.';
        }

        if (self::leadingZeroBits(hash('sha256', $nonce.$counter, true)) < $difficulty) {
            return 'Incorrect solution.';
        }

        // Each nonce can be redeemed once.
        try {
            if (! CacheStore::store()->add(CacheStore::key('challenge:'.$nonce), 1, 900)) {
                return 'Challenge already used.';
            }
        } catch (\Throwable) {
            //
        }

        return null;
    }

    public function clearanceCookie(Request $request): Cookie
    {
        $minutes = max(1, (int) $this->settings->get('challenge.clearance_minutes', 60));
        $expires = time() + $minutes * 60;
        $value = $expires.'.'.$this->sign("clearance|{$expires}|".$this->fingerprint($request));

        return Cookie::create($this->cookieName(), $value, $expires, '/', null, $request->isSecure(), true, true, Cookie::SAMESITE_LAX);
    }

    public function hasClearance(Request $request): bool
    {
        $value = $this->rawCookie($request, $this->cookieName());

        if ($value === null || ! preg_match('/^(\d{10,})\.([a-f0-9]{64})$/', $value, $m)) {
            return false;
        }

        if ((int) $m[1] < time()) {
            return false;
        }

        return hash_equals($this->sign("clearance|{$m[1]}|".$this->fingerprint($request)), $m[2]);
    }

    /**
     * Only redirect back to a local path, never to another host.
     */
    public static function safeRedirect(?string $target): string
    {
        $target = (string) $target;

        if ($target === '' || ! str_starts_with($target, '/') || str_starts_with($target, '//') || str_contains($target, '\\')) {
            return '/';
        }

        return $target;
    }

    public static function leadingZeroBits(string $binary): int
    {
        $bits = 0;

        foreach (str_split($binary) as $byte) {
            $value = ord($byte);

            if ($value === 0) {
                $bits += 8;

                continue;
            }

            return $bits + (7 - (int) floor(log($value, 2)));
        }

        return $bits;
    }

    protected function fingerprint(Request $request): string
    {
        return sha1($request->ip().'|'.Str::limit((string) $request->userAgent(), 300, ''));
    }

    protected function sign(string $data): string
    {
        $key = (string) config('app.key');

        if (str_starts_with($key, 'base64:')) {
            $key = (string) base64_decode(substr($key, 7));
        }

        return hash_hmac('sha256', $data, $key.'|firewall-challenge');
    }

    protected function rawCookie(Request $request, string $name): ?string
    {
        foreach (explode(';', (string) $request->headers->get('Cookie', '')) as $pair) {
            [$key, $value] = array_pad(explode('=', trim($pair), 2), 2, null);

            if ($key === $name && $value !== null) {
                return urldecode($value);
            }
        }

        $value = $request->cookies->get($name);

        return is_string($value) ? $value : null;
    }
}
