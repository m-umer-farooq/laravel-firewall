@php
    $name = 's['.str_replace('.', '][', $key).']';
    $id = 'f-'.str_replace(['.', '_'], '-', $key);
    $checked = (bool) old('s.'.$key, $settings->get($key));
@endphp
<div class="toggle-row">
    <label for="{{ $id }}">
        <span class="t-title">{{ $label }}@if (in_array($key, $overridden, true))<span class="custom-dot" title="Changed from the config default"></span>@endif</span>
        @isset($help)<div class="help">{{ $help }}</div>@endisset
    </label>
    <span class="switch">
        <input type="hidden" name="{{ $name }}" value="0">
        <input type="checkbox" id="{{ $id }}" name="{{ $name }}" value="1" @checked($checked)>
        <span class="slider"></span>
    </span>
</div>
