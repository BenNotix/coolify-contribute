<?php

namespace App\Services;

use Illuminate\Contracts\Process\ProcessResult;
use Illuminate\Support\Facades\File;
use Illuminate\Support\Facades\Process;

/**
 * Reads the secrets of a 1Password Environment with a service account token. 1Password has no HTTP API for
 * Environments, so this runs the 1Password CLI (`op`) that ships in the Coolify image.
 */
class OnePasswordService
{
    public const ENVIRONMENT_ID_PATTERN = '/^[a-z0-9]{26}$/';

    private const TIMEOUT = 30;

    public function __construct(private string $token) {}

    /**
     * `op service-account ratelimit` needs a valid token and works for every service account, also for one
     * that can only read Environments.
     */
    public function validate(): bool
    {
        try {
            return $this->run(['service-account', 'ratelimit', '--format', 'json'])->successful();
        } catch (\Throwable) {
            return false;
        }
    }

    /**
     * @return array<string, string>
     */
    public function fetchSecrets(string $environmentId): array
    {
        if (preg_match(self::ENVIRONMENT_ID_PATTERN, $environmentId) !== 1) {
            throw new \RuntimeException('1Password error: the Environment ID must be 26 lowercase letters and numbers.');
        }

        $result = $this->run(['environment', 'secret', 'list', $environmentId, '--reveal', '--format', 'json']);
        if (! $result->successful()) {
            throw new \RuntimeException('1Password error: '.$this->errorMessage($result));
        }

        $secrets = json_decode($result->output(), true);
        if (is_array($secrets) && ! array_is_list($secrets)) {
            $secrets = $secrets['secrets'] ?? null;
        }
        if (! is_array($secrets)) {
            throw new \RuntimeException('1Password error: the CLI returned an unexpected response.');
        }

        return collect($secrets)
            ->filter(fn ($secret) => is_array($secret) && filled($secret['name'] ?? null))
            ->mapWithKeys(fn (array $secret) => [(string) $secret['name'] => (string) ($secret['value'] ?? '')])
            ->all();
    }

    /**
     * Runs `op` with the token in the environment, never in the arguments, and without its cache, so runs for
     * the tokens of different teams share no secret data. `op` needs a configuration directory that only the
     * current user can access; the home directory of the web user is not writable.
     *
     * @param  list<string>  $arguments
     */
    private function run(array $arguments): ProcessResult
    {
        $configDirectory = sys_get_temp_dir().'/coolify-op-'.posix_geteuid();
        File::ensureDirectoryExists($configDirectory, 0700);

        return Process::timeout(self::TIMEOUT)
            ->env([
                'OP_SERVICE_ACCOUNT_TOKEN' => $this->token,
                'OP_CONFIG_DIR' => $configDirectory,
                // Connect settings take precedence over the service account token.
                'OP_CONNECT_HOST' => false,
                'OP_CONNECT_TOKEN' => false,
            ])
            ->run(['op', '--cache=false', ...$arguments]);
    }

    private function errorMessage(ProcessResult $result): string
    {
        if ($result->exitCode() === 127) {
            return 'the 1Password CLI (op) is not installed in the Coolify container.';
        }

        $line = collect(preg_split('/\R/', trim($result->errorOutput())))
            ->filter(fn (string $line) => str_contains($line, '[ERROR]'))
            ->last();
        if ($line === null) {
            return 'the CLI exited with code '.$result->exitCode().'.';
        }

        return trim(preg_replace('/^.*?\[ERROR\]\s+(\d{4}\/\d{2}\/\d{2} \d{2}:\d{2}:\d{2}\s+)?/', '', $line));
    }
}
