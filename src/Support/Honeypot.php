<?php

namespace Shieldwall\Firewall\Support;

use Illuminate\Support\HtmlString;

/**
 * Hidden form fields that only bots fill in. Render them with the
 * @firewallHoneypot Blade directive inside any <form>.
 */
final class Honeypot
{
    public static function field(): string
    {
        return (string) config('firewall.guards.honeypot.field', 'hp_website');
    }

    public static function timeField(): string
    {
        return (string) config('firewall.guards.honeypot.time_field', 'hp_time');
    }

    public static function render(): HtmlString
    {
        $field = e(self::field());
        $time = e(self::timeField());
        $stamp = e(encrypt(time()));

        return new HtmlString(
            '<div style="position:absolute!important;left:-10000px!important;top:auto!important;width:1px!important;height:1px!important;overflow:hidden!important" aria-hidden="true">'
            ."<label for=\"{$field}\">Leave this field empty</label>"
            ."<input type=\"text\" id=\"{$field}\" name=\"{$field}\" value=\"\" tabindex=\"-1\" autocomplete=\"off\">"
            ."<input type=\"hidden\" name=\"{$time}\" value=\"{$stamp}\">"
            .'</div>'
        );
    }
}
