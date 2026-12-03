<?php

namespace Shieldwall\Firewall\Models;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Prunable;

/**
 * @property int $id
 * @property string $ip
 * @property string $type
 * @property bool $blocked
 * @property string $method
 * @property string $url
 * @property string|null $user_agent
 * @property string|null $country
 * @property int|null $user_id
 * @property string|null $field
 * @property string|null $payload
 * @property string|null $description
 */
class FirewallLog extends Model
{
    use Prunable;

    public const UPDATED_AT = null;

    protected $table = 'firewall_logs';

    protected $guarded = [];

    protected $casts = ['blocked' => 'boolean'];

    public function getConnectionName(): ?string
    {
        return config('firewall.database.connection') ?? parent::getConnectionName();
    }

    public function prunable()
    {
        $days = (int) app(\Shieldwall\Firewall\Support\Settings::class)->get('log.retention_days', 30);

        return static::where('created_at', '<', now()->subDays(max(1, $days)));
    }
}
