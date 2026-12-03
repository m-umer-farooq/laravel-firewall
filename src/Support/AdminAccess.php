<?php

namespace Shieldwall\Firewall\Support;

/**
 * Admin IP allowlist for the dashboard and the "firewall.admin" middleware.
 */
class AdminAccess
{
    public function __construct(protected Settings $settings) {}

    /**
     * All allowlisted rules: FIREWALL_ADMIN_IPS (static) + dashboard entries.
     *
     * @return array<int, string>
     */
    public function rules(): array
    {
        return array_values(array_unique([
            ...(array) config('firewall.admin.static_ips', []),
            ...(array) $this->settings->get('admin.allowed_ips', []),
        ]));
    }

    public function isRestricted(): bool
    {
        return $this->rules() !== [];
    }

    public function allows(?string $ip, ?array $rules = null): bool
    {
        $rules ??= $this->rules();

        return $rules === [] || ($ip !== null && IpMatcher::matchesAny($ip, $rules));
    }
}
