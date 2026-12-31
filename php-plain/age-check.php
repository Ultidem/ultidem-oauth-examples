<?php
declare(strict_types=1);

const AGE_LEVELS = ['low', 'substantial', 'high'];

function ageResult(?string $reason = null): array
{
    if (($_SESSION['age']['proof']['exp'] ?? 0) <= time()) {
        $_SESSION['age']['proof'] = null;
    }
    if ($reason !== null) {
        $_SESSION['age']['reason'] = $reason;
    }
    return $_SESSION['age'];
}

function saveAge(?string $level, mixed $exp, bool $low, ?string $fact = null): array
{
    $now = time();
    if ($level === null || !is_int($exp) || $exp <= $now) {
        return ageResult($low ? 'NOT_PROVEN_OPTIONAL' : 'NOT_PROVEN');
    }
    $prior = ageResult()['proof'];
    unset($_SESSION['age']['reason']);
    if (!$prior || array_search($level, AGE_LEVELS, true) >= array_search($prior['level'], AGE_LEVELS, true)) {
        $evidence = match (true) {
            $level !== 'low' => ', from a passport or wallet licence',
            $fact === 'age_estimate' => ', from an age estimate',
            $fact !== null => ', from a less certain document check',
            default => ', from an estimate or a less certain document check (such as a physical licence)',
        };
        $_SESSION['age']['proof'] = ['level' => $level, 'exp' => min($exp, $now + 600), 'evidence' => $evidence];
    }
    return ageResult();
}

function ageToken(string $sub, array $claims, bool $low): array
{
    if (($claims['sub'] ?? null) !== $sub) {
        return ageResult('SUBJECT_NOT_SIGNED_IN_USER');
    }
    $groups = $claims['verified_claims'] ?? [];
    if (!is_array($groups) || !array_is_list($groups)) {
        $groups = [$groups];
    }
    $best = -1;
    foreach ($groups as $group) {
        $rank = array_search($group['verification']['assurance_level'] ?? null, AGE_LEVELS, true);
        if (($group['claims']['age_over_18'] ?? null) === true && $rank !== false && ($low || $rank > 0)) {
            $best = max($best, $rank);
        }
    }
    return saveAge(AGE_LEVELS[$best] ?? null, $claims['exp'] ?? null, $low);
}

function agePresentation(string $sub, array $request, bool $low, array $result): array
{
    if (!$result['ok']) {
        return ageResult($result['reason']);
    }
    if ($result['sub'] !== $sub) {
        return ageResult('SUBJECT_NOT_SIGNED_IN_USER');
    }
    foreach ($result['credentials'] as $proof) {
        $level = $proof['assuranceLevel'] ?? null;
        if (in_array($proof['fact'] ?? null, $request['credentials'][0]['facts'], true)
            && in_array($proof['name'] ?? null, $low ? ['age', 'age_low', 'age_estimate'] : ['age'], true)
            && in_array($proof['disclosed']['over_18'] ?? null, [1, 1.0], true)
            && in_array($level, AGE_LEVELS, true) && ($low || $level !== 'low')) {
            return saveAge($level, $proof['exp'] ?? null, $low, $proof['name']);
        }
    }
    return ageResult($low ? 'NOT_PROVEN_OPTIONAL' : 'NOT_PROVEN');
}
