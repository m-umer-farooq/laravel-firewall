<?php

namespace Shieldwall\Firewall\Support;

use Illuminate\Contracts\Cache\Repository;
use Illuminate\Support\Facades\Cache;

final class CacheStore
{
    public static function store(): Repository
    {
        return Cache::store(config('firewall.cache.store'));
    }

    public static function key(string $key): string
    {
        return config('firewall.cache.prefix', 'firewall:').$key;
    }
}
