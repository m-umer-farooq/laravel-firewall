<?php

namespace Shieldwall\Firewall\Models;

use Illuminate\Database\Eloquent\Model;

/**
 * @property string $key
 * @property mixed $value
 */
class FirewallSetting extends Model
{
    protected $table = 'firewall_settings';

    protected $guarded = [];

    protected $casts = ['value' => 'json'];

    public function getConnectionName(): ?string
    {
        return config('firewall.database.connection') ?? parent::getConnectionName();
    }
}
