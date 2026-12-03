<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function getConnection(): ?string
    {
        return config('firewall.database.connection');
    }

    public function up(): void
    {
        Schema::create('firewall_settings', function (Blueprint $table) {
            $table->id();
            $table->string('key')->unique();
            $table->json('value')->nullable();
            $table->timestamps();
        });

        Schema::create('firewall_ips', function (Blueprint $table) {
            $table->id();
            $table->string('ip', 64);
            $table->string('type', 16)->index(); // whitelist | blacklist
            $table->string('reason')->nullable();
            $table->string('source', 16)->default('manual'); // manual | auto | console
            $table->unsignedInteger('hits')->default(0);
            $table->unsignedSmallInteger('strikes')->default(0); // auto-blocks so far, for escalation
            $table->timestamp('expires_at')->nullable()->index();
            $table->timestamps();

            $table->unique(['ip', 'type']);
        });

        Schema::create('firewall_logs', function (Blueprint $table) {
            $table->id();
            $table->string('ip', 64)->index();
            $table->string('type', 32)->index();
            $table->boolean('blocked')->default(true);
            $table->string('method', 10);
            $table->text('url');
            $table->string('user_agent', 512)->nullable();
            $table->string('country', 8)->nullable();
            $table->unsignedBigInteger('user_id')->nullable();
            $table->string('field')->nullable();
            $table->text('payload')->nullable();
            $table->string('description')->nullable();
            $table->timestamp('created_at')->nullable()->index();
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('firewall_logs');
        Schema::dropIfExists('firewall_ips');
        Schema::dropIfExists('firewall_settings');
    }
};
