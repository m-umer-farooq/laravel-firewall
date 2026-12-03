<?php

namespace Shieldwall\Firewall\Models;

use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Support\Carbon;

/**
 * @property int $id
 * @property string $ip
 * @property string $type
 * @property string|null $reason
 * @property string $source
 * @property int $hits
 * @property int $strikes
 * @property Carbon|null $expires_at
 */
class FirewallIp extends Model
{
    public const WHITELIST = 'whitelist';

    public const BLACKLIST = 'blacklist';

    protected $table = 'firewall_ips';

    protected $guarded = [];

    protected $casts = [
        'expires_at' => 'datetime',
        'hits' => 'integer',
        'strikes' => 'integer',
    ];

    public function getConnectionName(): ?string
    {
        return config('firewall.database.connection') ?? parent::getConnectionName();
    }

    public function scopeActive(Builder $query): Builder
    {
        return $query->where(fn (Builder $q) => $q->whereNull('expires_at')->orWhere('expires_at', '>', now()));
    }

    public function scopeWhitelist(Builder $query): Builder
    {
        return $query->where('type', self::WHITELIST);
    }

    public function scopeBlacklist(Builder $query): Builder
    {
        return $query->where('type', self::BLACKLIST);
    }

    public function isExpired(): bool
    {
        return $this->expires_at !== null && $this->expires_at->isPast();
    }
}
