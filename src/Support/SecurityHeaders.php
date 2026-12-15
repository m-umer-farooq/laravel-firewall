<?php

namespace Shieldwall\Firewall\Support;

use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

/**
 * Adds security response headers. Headers the app already set are never
 * overwritten, so a route can still send its own CSP or frame policy.
 */
class SecurityHeaders
{
    public function __construct(protected Settings $settings) {}

    public function apply(Request $request, Response $response): void
    {
        if (! $this->settings->enabled('enabled') || ! $this->settings->enabled('headers.enabled')) {
            return;
        }

        foreach ($this->headers($request) as $name => $value) {
            if ($value !== null && $value !== '' && ! $response->headers->has($name)) {
                $response->headers->set($name, (string) $value);
            }
        }

        foreach ((array) $this->settings->get('headers.remove', []) as $name) {
            $response->headers->remove((string) $name);

            if (strcasecmp((string) $name, 'X-Powered-By') === 0 && ! headers_sent()) {
                header_remove('X-Powered-By');
            }
        }
    }

    /**
     * @return array<string, string|null>
     */
    public function headers(Request $request): array
    {
        $headers = (array) $this->settings->get('headers.values', []);

        $csp = trim((string) $this->settings->get('headers.csp', ''));
        if ($csp !== '') {
            $name = $this->settings->enabled('headers.csp_report_only')
                ? 'Content-Security-Policy-Report-Only'
                : 'Content-Security-Policy';
            $headers[$name] = $csp;
        }

        // HSTS is only meaningful (and only honoured) over HTTPS.
        if ($request->isSecure() && $this->settings->enabled('headers.hsts.enabled')) {
            $value = 'max-age='.max(0, (int) $this->settings->get('headers.hsts.max_age', 31536000));

            if ($this->settings->enabled('headers.hsts.include_subdomains')) {
                $value .= '; includeSubDomains';
            }

            if ($this->settings->enabled('headers.hsts.preload')) {
                $value .= '; preload';
            }

            $headers['Strict-Transport-Security'] = $value;
        }

        return $headers;
    }
}
