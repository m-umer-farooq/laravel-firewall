<?php

use Illuminate\Support\Facades\Route;
use Shieldwall\Firewall\Http\Controllers\DashboardController;
use Shieldwall\Firewall\Http\Controllers\IpController;
use Shieldwall\Firewall\Http\Controllers\LogController;
use Shieldwall\Firewall\Http\Controllers\SettingsController;

Route::get('/', [DashboardController::class, 'index'])->name('dashboard');

Route::get('/settings', [SettingsController::class, 'edit'])->name('settings');
Route::put('/settings', [SettingsController::class, 'update'])->name('settings.update');
Route::post('/settings/reset', [SettingsController::class, 'reset'])->name('settings.reset');
Route::post('/settings/test-notification', [SettingsController::class, 'testNotification'])->name('settings.test-notification');

Route::get('/ips', [IpController::class, 'index'])->name('ips.index');
Route::post('/ips', [IpController::class, 'store'])->name('ips.store');
Route::delete('/ips/{id}', [IpController::class, 'destroy'])->whereNumber('id')->name('ips.destroy');

Route::get('/logs', [LogController::class, 'index'])->name('logs.index');
Route::get('/logs/{id}', [LogController::class, 'show'])->whereNumber('id')->name('logs.show');
Route::post('/logs/{id}/block', [LogController::class, 'block'])->whereNumber('id')->name('logs.block');
Route::delete('/logs', [LogController::class, 'clear'])->name('logs.clear');
