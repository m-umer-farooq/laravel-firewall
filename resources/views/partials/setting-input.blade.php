@php
    $name = 's['.str_replace('.', '][', $key).']';
    $id = 'f-'.str_replace(['.', '_'], '-', $key);
    $value = $settings->get($key);
    $value = old('s.'.$key, is_array($value) ? implode("\n", $value) : $value);
    $type = $type ?? 'text';
@endphp
<label class="field" for="{{ $id }}">
    <span class="field-label">{{ $label }}@if (in_array($key, $overridden, true))<span class="custom-dot" title="Changed from the config default"></span>@endif</span>
    @if ($type === 'textarea')
        <textarea id="{{ $id }}" name="{{ $name }}" spellcheck="false" placeholder="{{ $placeholder ?? '' }}">{{ $value }}</textarea>
    @elseif ($type === 'select')
        <select id="{{ $id }}" name="{{ $name }}">
            @foreach ($options as $optValue => $optLabel)
                <option value="{{ $optValue }}" @selected((string) $value === (string) $optValue)>{{ $optLabel }}</option>
            @endforeach
        </select>
    @else
        <input id="{{ $id }}" type="{{ $type }}" name="{{ $name }}" value="{{ $value }}" @isset($min) min="{{ $min }}" @endisset @isset($max) max="{{ $max }}" @endisset placeholder="{{ $placeholder ?? '' }}">
    @endif
    @isset($help)<div class="help">{{ $help }}</div>@endisset
</label>
