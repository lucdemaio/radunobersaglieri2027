<?php
declare(strict_types=1);

header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store, no-cache, must-revalidate, max-age=0');
header('X-Content-Type-Options: nosniff');

if ($_SERVER['REQUEST_METHOD'] !== 'GET') {
    http_response_code(405);
    header('Allow: GET');
    echo json_encode(['error' => 'Method not allowed']);
    exit;
}

$counterPath = __DIR__ . '/pages/uploads/.visitor-count';
$counterFile = @fopen($counterPath, 'c+');

if ($counterFile === false || !flock($counterFile, LOCK_EX)) {
    if (is_resource($counterFile)) {
        fclose($counterFile);
    }
    http_response_code(500);
    echo json_encode(['error' => 'Counter unavailable']);
    exit;
}

$storedCount = trim(stream_get_contents($counterFile));
$visitors = ctype_digit($storedCount) ? (int) $storedCount : 0;
$visitors++;
$encodedCount = (string) $visitors;

rewind($counterFile);
$savedBytes = fwrite($counterFile, $encodedCount);
$saved = $savedBytes === strlen($encodedCount) && ftruncate($counterFile, strlen($encodedCount));
fflush($counterFile);
flock($counterFile, LOCK_UN);
fclose($counterFile);

if (!$saved) {
    http_response_code(500);
    echo json_encode(['error' => 'Counter unavailable']);
    exit;
}

echo json_encode(['visitors' => $visitors]);