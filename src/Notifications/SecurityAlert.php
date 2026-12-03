<?php

namespace Shieldwall\Firewall\Notifications;

use Illuminate\Bus\Queueable;
use Illuminate\Contracts\Queue\ShouldQueue;
use Illuminate\Notifications\Messages\MailMessage;
use Illuminate\Notifications\Notification;

/**
 * E-mail alert. Queued when the app has a queue connection other than sync.
 */
class SecurityAlert extends Notification implements ShouldQueue
{
    use Queueable;

    /**
     * @param  array<string, string|null>  $details
     */
    public function __construct(
        public string $subject,
        public string $summary,
        public array $details = [],
        public ?string $actionUrl = null,
    ) {}

    public function via(object $notifiable): array
    {
        return ['mail'];
    }

    public function toMail(object $notifiable): MailMessage
    {
        $mail = (new MailMessage)
            ->subject('[Firewall] '.$this->subject)
            ->line($this->summary);

        foreach ($this->details as $label => $value) {
            if ($value !== null && $value !== '') {
                $mail->line("**{$label}:** {$value}");
            }
        }

        if ($this->actionUrl) {
            $mail->action('Open firewall dashboard', $this->actionUrl);
        }

        return $mail->line('Sent by the '.config('app.name').' firewall.');
    }

    public function toArray(object $notifiable): array
    {
        return ['subject' => $this->subject, 'summary' => $this->summary, 'details' => $this->details];
    }
}
