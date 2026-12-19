<?php
declare(strict_types=1);

session_set_cookie_params([
    'httponly' => true,
    'secure' => !empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off',
    'samesite' => 'Strict',
]);
session_start();

const GALLERY_PASSWORD_SALT = '934424b089f5b3aa1cb9a7c7d833fb55';
const GALLERY_PASSWORD_HASH = 'dbbc9153391ca08ada88405a6b82dc792415b6b6523a25cbea1834e5924812dc';
const GALLERY_MAX_FILES = 10;
const GALLERY_MAX_FILE_SIZE = 8388608;

$galleryDataDirectory = __DIR__ . '/gallery-data';
$galleryUploadDirectory = __DIR__ . '/gallery-uploads';
$galleryDataFile = $galleryDataDirectory . '/photos.json';
$galleryError = '';
$gallerySuccess = isset($_GET['uploaded'])
    ? 'Le foto sono state aggiunte alla galleria.'
    : (isset($_GET['updated'])
        ? 'La foto o la didascalia sono state aggiornate.'
        : (isset($_GET['deleted']) ? 'La foto è stata cancellata.' : ''));

function galleryEscape(string $value): string
{
    return htmlspecialchars($value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

function galleryEnsureDirectory(string $directory): bool
{
    return is_dir($directory) || mkdir($directory, 0755, true);
}

function galleryReadPosts(string $file): array
{
    if (!is_file($file)) {
        return [];
    }

    $contents = file_get_contents($file);
    if ($contents === false) {
        throw new RuntimeException('Impossibile leggere l’archivio della galleria.');
    }

    $posts = json_decode($contents, true, 512, JSON_THROW_ON_ERROR);
    if (!is_array($posts)) {
        throw new RuntimeException('L’archivio della galleria non è valido.');
    }

    foreach ($posts as $post) {
        if (!is_array($post) || !isset($post['caption'], $post['files']) || !is_string($post['caption']) || !is_array($post['files'])) {
            throw new RuntimeException('L’archivio della galleria non è valido.');
        }
    }

    return $posts;
}

function galleryWritePosts(string $directory, string $file, array $posts): void
{
    if (!galleryEnsureDirectory($directory)) {
        throw new RuntimeException('Impossibile accedere all’archivio della galleria.');
    }

    $json = json_encode($posts, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR);
    $temporaryFile = tempnam($directory, 'gallery-');
    if ($temporaryFile === false) {
        throw new RuntimeException('Impossibile aggiornare l’archivio della galleria.');
    }

    if (file_put_contents($temporaryFile, $json, LOCK_EX) === false || !rename($temporaryFile, $file)) {
        if (is_file($temporaryFile)) {
            unlink($temporaryFile);
        }
        throw new RuntimeException('Impossibile aggiornare l’archivio della galleria.');
    }
}

function galleryValidImageUpload(array $file): ?string
{
    if (($file['error'] ?? UPLOAD_ERR_NO_FILE) !== UPLOAD_ERR_OK) {
        return null;
    }

    $mimeExtensions = [
        'image/jpeg' => 'jpg',
        'image/png' => 'png',
        'image/webp' => 'webp',
        'image/gif' => 'gif',
    ];
    $temporaryPath = $file['tmp_name'] ?? '';
    $size = (int) ($file['size'] ?? 0);
    $mimeType = is_string($temporaryPath) && is_uploaded_file($temporaryPath)
        ? (new finfo(FILEINFO_MIME_TYPE))->file($temporaryPath)
        : false;

    if (
        $size < 1 ||
        $size > GALLERY_MAX_FILE_SIZE ||
        $mimeType === false ||
        !isset($mimeExtensions[$mimeType]) ||
        getimagesize($temporaryPath) === false
    ) {
        return null;
    }

    return $mimeExtensions[$mimeType];
}

if (empty($_SESSION['gallery_csrf'])) {
    $_SESSION['gallery_csrf'] = bin2hex(random_bytes(32));
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $submittedToken = $_POST['csrf_token'] ?? '';
    if (!is_string($submittedToken) || !hash_equals($_SESSION['gallery_csrf'], $submittedToken)) {
        http_response_code(400);
        $galleryError = 'La richiesta è scaduta o non è valida. Ricarica la pagina e riprova.';
    } else {
        $action = $_POST['action'] ?? '';

        if ($action === 'login') {
            $lockedUntil = (int) ($_SESSION['gallery_login_locked_until'] ?? 0);
            $attempts = (int) ($_SESSION['gallery_login_attempts'] ?? 0);
            $password = $_POST['password'] ?? '';
            $passwordHash = is_string($password)
                ? hash_pbkdf2('sha256', $password, hex2bin(GALLERY_PASSWORD_SALT), 200000, 64)
                : '';

            if ($lockedUntil > time()) {
                $galleryError = 'Troppi tentativi di accesso. Riprova tra qualche minuto.';
            } elseif (hash_equals(GALLERY_PASSWORD_HASH, $passwordHash)) {
                session_regenerate_id(true);
                $_SESSION['gallery_authenticated'] = true;
                $_SESSION['gallery_login_attempts'] = 0;
                unset($_SESSION['gallery_login_locked_until']);
                header('Location: gallery.php');
                exit;
            } else {
                $_SESSION['gallery_login_attempts'] = $attempts + 1;
                if ($_SESSION['gallery_login_attempts'] >= 5) {
                    $_SESSION['gallery_login_locked_until'] = time() + 300;
                    $_SESSION['gallery_login_attempts'] = 0;
                }
                $galleryError = 'Password non corretta.';
            }
        } elseif ($action === 'logout') {
            unset($_SESSION['gallery_authenticated']);
            session_regenerate_id(true);
            header('Location: gallery.php');
            exit;
        } elseif ($action === 'upload' && !empty($_SESSION['gallery_authenticated'])) {
            $caption = trim((string) ($_POST['caption'] ?? ''));
            $files = $_FILES['photos'] ?? null;

            if ($caption === '' || strlen($caption) > 500) {
                $galleryError = 'Inserisci un testo di massimo 500 caratteri.';
            } elseif (
                !is_array($files) ||
                !isset($files['name'], $files['tmp_name'], $files['error'], $files['size']) ||
                !is_array($files['name']) ||
                !is_array($files['tmp_name']) ||
                !is_array($files['error']) ||
                !is_array($files['size']) ||
                count($files['name']) !== count($files['tmp_name']) ||
                count($files['name']) !== count($files['error']) ||
                count($files['name']) !== count($files['size'])
            ) {
                $galleryError = 'Seleziona almeno una foto da caricare.';
            } else {
                $uploads = [];
                $fileCount = count($files['name']);
                $mimeExtensions = [
                    'image/jpeg' => 'jpg',
                    'image/png' => 'png',
                    'image/webp' => 'webp',
                    'image/gif' => 'gif',
                ];

                if ($fileCount < 1 || $fileCount > GALLERY_MAX_FILES) {
                    $galleryError = 'Puoi caricare da 1 a 10 foto per volta.';
                } else {
                    $fileInfo = new finfo(FILEINFO_MIME_TYPE);
                    for ($index = 0; $index < $fileCount; $index++) {
                        $uploadError = $files['error'][$index];
                        if ($uploadError !== UPLOAD_ERR_OK) {
                            $galleryError = 'Una o più foto non sono state caricate. Verifica le dimensioni e riprova.';
                            break;
                        }

                        $temporaryPath = $files['tmp_name'][$index];
                        $size = (int) $files['size'][$index];
                        $mimeType = is_uploaded_file($temporaryPath)
                            ? $fileInfo->file($temporaryPath)
                            : false;

                        if (
                            $size < 1 ||
                            $size > GALLERY_MAX_FILE_SIZE ||
                            $mimeType === false ||
                            !isset($mimeExtensions[$mimeType]) ||
                            getimagesize($temporaryPath) === false
                        ) {
                            $galleryError = 'Sono ammesse solo immagini JPEG, PNG, WebP o GIF fino a 8 MB ciascuna.';
                            break;
                        }

                        $uploads[] = [
                            'temporary_path' => $temporaryPath,
                            'extension' => $mimeExtensions[$mimeType],
                        ];
                    }

                    if ($galleryError === '') {
                        if (!galleryEnsureDirectory($galleryDataDirectory) || !galleryEnsureDirectory($galleryUploadDirectory)) {
                            $galleryError = 'Impossibile preparare lo spazio di archiviazione delle foto.';
                        } else {
                            $savedFiles = [];
                            foreach ($uploads as $upload) {
                                $filename = bin2hex(random_bytes(16)) . '.' . $upload['extension'];
                                if (!move_uploaded_file($upload['temporary_path'], $galleryUploadDirectory . '/' . $filename)) {
                                    $galleryError = 'Non è stato possibile salvare una delle foto selezionate.';
                                    break;
                                }
                                $savedFiles[] = $filename;
                            }

                            if ($galleryError === '') {
                                try {
                                    $posts = galleryReadPosts($galleryDataFile);
                                    array_unshift($posts, [
                                        'caption' => $caption,
                                        'files' => $savedFiles,
                                        'created_at' => date(DATE_ATOM),
                                    ]);
                                    galleryWritePosts($galleryDataDirectory, $galleryDataFile, $posts);
                                } catch (Throwable $exception) {
                                    foreach ($savedFiles as $savedFile) {
                                        unlink($galleryUploadDirectory . '/' . $savedFile);
                                    }
                                    $galleryError = $exception->getMessage();
                                }
                            } else {
                                foreach ($savedFiles as $savedFile) {
                                    unlink($galleryUploadDirectory . '/' . $savedFile);
                                }
                            }

                            if ($galleryError === '') {
                                header('Location: gallery.php?uploaded=1');
                                exit;
                            }
                        }
                    }
                }
            }
        } elseif (
            in_array($action, ['update-photo', 'delete-photo'], true) &&
            !empty($_SESSION['gallery_authenticated'])
        ) {
            try {
                $posts = galleryReadPosts($galleryDataFile);
                $postIndex = filter_var($_POST['post_index'] ?? null, FILTER_VALIDATE_INT);
                $filename = basename((string) ($_POST['photo_filename'] ?? ''));

                if (
                    $postIndex === false ||
                    !isset($posts[$postIndex]) ||
                    !in_array($filename, $posts[$postIndex]['files'], true)
                ) {
                    throw new RuntimeException('La foto selezionata non è più disponibile.');
                }

                if ($action === 'delete-photo') {
                    $posts[$postIndex]['files'] = array_values(array_filter(
                        $posts[$postIndex]['files'],
                        static fn(string $storedFilename): bool => $storedFilename !== $filename
                    ));
                    if ($posts[$postIndex]['files'] === []) {
                        array_splice($posts, $postIndex, 1);
                    }

                    galleryWritePosts($galleryDataDirectory, $galleryDataFile, $posts);
                    $oldFilePath = $galleryUploadDirectory . '/' . $filename;
                    if (is_file($oldFilePath) && !unlink($oldFilePath)) {
                        throw new RuntimeException('La foto è stata rimossa dalla galleria, ma il file non è stato eliminato dal server.');
                    }
                    header('Location: gallery.php?deleted=1');
                    exit;
                }

                $caption = trim((string) ($_POST['caption'] ?? ''));
                if ($caption === '' || strlen($caption) > 500) {
                    throw new RuntimeException('Inserisci un testo di massimo 500 caratteri.');
                }

                $replacement = $_FILES['replacement'] ?? null;
                $replacementFilename = '';
                if (is_array($replacement) && ($replacement['error'] ?? UPLOAD_ERR_NO_FILE) !== UPLOAD_ERR_NO_FILE) {
                    $extension = galleryValidImageUpload($replacement);
                    if ($extension === null) {
                        throw new RuntimeException('La nuova immagine deve essere JPEG, PNG, WebP o GIF e non superare 8 MB.');
                    }
                    if (!galleryEnsureDirectory($galleryUploadDirectory)) {
                        throw new RuntimeException('Impossibile accedere allo spazio di archiviazione delle foto.');
                    }

                    $replacementFilename = bin2hex(random_bytes(16)) . '.' . $extension;
                    if (!move_uploaded_file($replacement['tmp_name'], $galleryUploadDirectory . '/' . $replacementFilename)) {
                        throw new RuntimeException('Non è stato possibile salvare la nuova immagine.');
                    }
                    $photoPosition = array_search($filename, $posts[$postIndex]['files'], true);
                    $posts[$postIndex]['files'][$photoPosition] = $replacementFilename;
                }

                $posts[$postIndex]['caption'] = $caption;
                try {
                    galleryWritePosts($galleryDataDirectory, $galleryDataFile, $posts);
                } catch (Throwable $exception) {
                    if ($replacementFilename !== '') {
                        unlink($galleryUploadDirectory . '/' . $replacementFilename);
                    }
                    throw $exception;
                }

                if ($replacementFilename !== '' && is_file($galleryUploadDirectory . '/' . $filename)) {
                    unlink($galleryUploadDirectory . '/' . $filename);
                }
                header('Location: gallery.php?updated=1');
                exit;
            } catch (Throwable $exception) {
                $galleryError = $exception->getMessage();
            }
        } else {
            http_response_code(403);
            $galleryError = 'Accedi per poter caricare le foto.';
        }
    }
}

try {
    $galleryPosts = galleryReadPosts($galleryDataFile);
} catch (Throwable $exception) {
    $galleryPosts = [];
    $galleryError = $exception->getMessage();
}
?>
<!doctype html>
<html lang="it">
    <head>
        <meta charset="UTF-8" />
        <meta name="viewport" content="width=device-width, initial-scale=1.0" />
        <title>Galleria - Raduno Nazionale Bersaglieri 2027</title>
        <link rel="stylesheet" href="../css/styles.css" />
        <script src="https://cdn.botpress.cloud/webchat/v3.6/inject.js"></script>
        <script
            src="https://files.bpcontent.cloud/2026/05/23/15/20260523153005-SQ76N0O8.js"
            defer
        ></script>
        <style>
            /* Nascondi il link "by Botpress" */
            a[href*="botpress.com/?from=webchat"],
            a[href*="botpress.com"] {
                display: none !important;
                visibility: hidden !important;
                position: absolute !important;
                left: -9999px !important;
            }
            /* Nascondi il paragrafo contenente il link */
            p:has(a[href*="botpress.com"]) {
                display: none !important;
            }
            .gallery-grid {
                display: grid;
                grid-template-columns: repeat(auto-fill, minmax(280px, 1fr));
                gap: 2rem;
                padding: 2rem 0;
            }

            .gallery-admin {
                width: min(100%, 360px);
                margin: 1.5rem 0 0 auto;
                padding: 0.7rem 1rem;
                border: 1px solid rgba(0, 0, 0, 0.12);
                border-radius: 10px;
                background: rgba(255, 255, 255, 0.75);
                color: var(--text-light);
                font-size: 0.88rem;
            }

            .gallery-admin summary {
                color: var(--text-light);
                cursor: pointer;
                text-align: right;
            }

            .gallery-admin[open] {
                padding: 1rem;
                background: var(--light-bg);
            }

            .gallery-admin h3 {
                margin-bottom: 0.75rem;
                color: var(--dark-bg);
            }

            .gallery-admin form {
                display: grid;
                gap: 1rem;
            }

            .gallery-admin label {
                display: grid;
                gap: 0.45rem;
                font-weight: 600;
            }

            .gallery-admin input,
            .gallery-admin textarea {
                width: 100%;
                padding: 0.8rem;
                border: 1px solid #c9c9c9;
                border-radius: 8px;
                font: inherit;
            }

            .gallery-admin button {
                justify-self: start;
                padding: 0.8rem 1.2rem;
                border: 0;
                border-radius: 999px;
                background: var(--primary-color);
                color: var(--white);
                font: inherit;
                font-weight: 700;
                cursor: pointer;
            }

            .gallery-manage-list {
                display: grid;
                gap: 1rem;
                margin-top: 1.5rem;
            }

            .gallery-manage-item {
                display: grid;
                grid-template-columns: 120px minmax(0, 1fr);
                gap: 1rem;
                padding: 1rem;
                border: 1px solid rgba(0, 0, 0, 0.12);
                border-radius: 10px;
                background: var(--white);
            }

            .gallery-manage-item img {
                width: 120px;
                height: 100px;
                border-radius: 8px;
                object-fit: cover;
            }

            .gallery-manage-item .gallery-delete-button {
                background: #8d2f1e;
            }

            @media (max-width: 520px) {
                .gallery-manage-item {
                    grid-template-columns: 1fr;
                }
            }

            .gallery-admin-message {
                margin: 0 auto 1rem;
                padding: 0.85rem 1rem;
                border-radius: 8px;
                background: #e8f4eb;
                color: #245c32;
            }

            .gallery-admin-error {
                background: #fff0ed;
                color: #8d2f1e;
            }

            .gallery-item {
                position: relative;
                overflow: hidden;
                border-radius: 15px;
                box-shadow: 0 10px 30px rgba(0, 0, 0, 0.1);
                transition: var(--transition);
                height: 300px;
                cursor: pointer;
            }

            .gallery-uploaded-card {
                min-width: 0;
            }

            .gallery-uploaded-card .gallery-item {
                margin-bottom: 0.65rem;
            }

            .gallery-uploaded-caption {
                margin: 0;
                color: var(--dark-bg);
                font-weight: 600;
                text-align: center;
            }

            .gallery-item img {
                width: 100%;
                height: 100%;
                object-fit: cover;
                transition: var(--transition);
            }

            .gallery-item:hover img {
                transform: scale(1.1) rotate(2deg);
            }

            .gallery-overlay {
                position: absolute;
                top: 0;
                left: 0;
                width: 100%;
                height: 100%;
                background: linear-gradient(
                    135deg,
                    rgba(196, 91, 62, 0.8),
                    rgba(255, 107, 107, 0.8)
                );
                display: flex;
                align-items: center;
                justify-content: center;
                opacity: 0;
                transition: var(--transition);
            }

            .gallery-item:hover .gallery-overlay {
                opacity: 1;
            }

            .gallery-text {
                color: white;
                text-align: center;
                transform: translateY(20px);
                transition: var(--transition);
            }

            .gallery-item:hover .gallery-text {
                transform: translateY(0);
            }

            .gallery-text h3 {
                font-size: 1.3rem;
                margin-bottom: 0.5rem;
            }

            .gallery-text p {
                font-size: 0.9rem;
                opacity: 0.9;
            }

            /* Modal styles */
            .modal {
                display: none;
                position: fixed;
                z-index: 5000;
                left: 0;
                top: 0;
                width: 100%;
                height: 100%;
                background: rgba(0, 0, 0, 0.95);
                animation: fadeIn 0.3s ease;
            }

            @keyframes fadeIn {
                from {
                    opacity: 0;
                }
                to {
                    opacity: 1;
                }
            }

            .modal-content {
                position: absolute;
                top: 50%;
                left: 50%;
                transform: translate(-50%, -50%);
                max-width: 90%;
                max-height: 90%;
            }

            .modal-content img {
                width: 100%;
                height: auto;
                border-radius: 10px;
                box-shadow: 0 20px 60px rgba(0, 0, 0, 0.5);
            }

            .modal-close {
                position: absolute;
                top: 20px;
                right: 40px;
                font-size: 3rem;
                color: white;
                cursor: pointer;
                transition: var(--transition);
                user-select: none;
            }

            .modal-close:hover {
                color: var(--primary-color);
                transform: rotate(90deg);
            }

            .modal-caption {
                color: white;
                text-align: center;
                margin-top: 1rem;
                font-size: 1.2rem;
            }
        </style>
    </head>
    <body>
        <!-- Navigation -->
        <nav class="navbar">
            <div class="nav-container">
                <a
                    href="https://www.assobersaglieri.it"
                    class="nav-logo"
                    style="text-decoration: none"
                    target="_blank"
                    rel="noopener noreferrer"
                >
                    <img
                        src="../logo/Logo ANB Ufficiale.png"
                        alt="Raduno Nazionale Bersaglieri 2027"
                        style="height: 80px"
                    />
                </a>
                <button
                    class="mobile-menu-toggle"
                    id="mobileMenuBtn"
                    aria-label="Toggle menu"
                    aria-expanded="false"
                >
                    ☰
                </button>
                <ul class="nav-menu" id="navMenu">
                    <li><a href="../personalita.html">Personalità</a></li>
                    <li><a href="../index.html">Home</a></li>
                    <li><a href="about.html">Chi Siamo</a></li>
                    <li><a href="program.html">Programma</a></li>
                    <li><a href="raduni-storici.html">Raduni Storici</a></li>
                    <li><a href="fanfare.html">Fanfare</a></li>
                    <li><a href="gallery.php">Galleria</a></li>
                    <li>
                        <a href="itinerari.html"
                            >Itinerari e punti di interesse</a
                        >
                    </li>
                    <li><a href="rassegnastampa.html">Rassegna Stampa</a></li>
                    <li><a href="comitato-organizzatore.html">Comitato organizzatore</a></li>
                    <li><a href="contact.html">Contatti</a></li>
                    <li>
                        <a href="../app radunobersaglieri2027.apk" class="app-logo-link" data-app-logo="../logo/logo mauro trasparente.png" aria-label="Scarica l'app ufficiale del Raduno Bersaglieri 2027">
                            <img src="../logo/logo mauro trasparente.png" alt="App Raduno Bersaglieri 2027" />
                        </a>
                    </li>
                    <li>
                        <a 
                            href="https://www.facebook.com/profile.php?id=61591016851486" 
                            target="_blank" 
                            rel="noopener noreferrer"
                            class="facebook-link"
                            aria-label="Seguici su Facebook"
                        >
                            <svg class="facebook-icon" viewBox="0 0 24 24" fill="currentColor" xmlns="http://www.w3.org/2000/svg">
                                <path d="M24 12.073c0-6.627-5.373-12-12-12s-12 5.373-12 12c0 5.99 4.388 10.954 10.125 11.854v-8.385H7.078v-3.47h3.047V9.43c0-3.007 1.792-4.669 4.533-4.669 1.312 0 2.686.235 2.686.235v2.953H15.83c-1.491 0-1.956.925-1.956 1.874v2.25h3.328l-.532 3.47h-2.796v8.385C19.612 23.027 24 18.062 24 12.073z"/>
                            </svg>
                        </a>
                    </li>
                    <li>
                        <a 
                            href="https://www.instagram.com/vigevano2027/" 
                            target="_blank" 
                            rel="noopener noreferrer"
                            class="instagram-link"
                            aria-label="Seguici su Instagram"
                        >
                            <svg class="instagram-icon" viewBox="0 0 24 24" fill="currentColor" xmlns="http://www.w3.org/2000/svg">
                                <path d="M12 2.163c3.204 0 3.584.012 4.85.07 3.252.148 4.771 1.691 4.919 4.919.058 1.265.069 1.645.069 4.849 0 3.205-.012 3.584-.069 4.849-.149 3.225-1.664 4.771-4.919 4.919-1.266.058-1.644.07-4.85.07-3.204 0-3.584-.012-4.849-.07-3.26-.149-4.771-1.699-4.919-4.92-.058-1.265-.07-1.644-.07-4.849 0-3.204.013-3.583.07-4.849.149-3.227 1.664-4.771 4.919-4.919 1.266-.057 1.645-.069 4.849-.069zm0-2.163c-3.259 0-3.667.014-4.947.072-4.358.2-6.78 2.618-6.98 6.98-.059 1.281-.073 1.689-.073 4.948 0 3.259.014 3.668.072 4.948.2 4.358 2.618 6.78 6.98 6.98 1.281.058 1.689.072 4.948.072 3.259 0 3.668-.014 4.948-.072 4.354-.2 6.782-2.618 6.979-6.98.059-1.28.073-1.689.073-4.948 0-3.259-.014-3.667-.072-4.947-.196-4.354-2.617-6.78-6.979-6.98-1.281-.059-1.69-.073-4.949-.073zm0 5.838c-3.403 0-6.162 2.759-6.162 6.162s2.759 6.163 6.162 6.163 6.162-2.759 6.162-6.163c0-3.403-2.759-6.162-6.162-6.162zm0 10.162c-2.209 0-4-1.79-4-4 0-2.209 1.791-4 4-4s4 1.791 4 4c0 2.21-1.791 4-4 4zm6.406-11.845c-.796 0-1.441.645-1.441 1.44s.645 1.44 1.441 1.44c.795 0 1.439-.645 1.439-1.44s-.644-1.44-1.439-1.44z"/>
                            </svg>
                        </a>
                    </li>
                </ul>
                <a href="https://www.assobersaglieri.it" class="nav-logo nav-logo-right" target="_blank" rel="noopener noreferrer" aria-label="Associazione Nazionale Bersaglieri">
                    <img src="../logo/Logo ANB Ufficiale.png" alt="Logo ANB Ufficiale" />
                </a>
            </div>
        </nav>

        <!-- Hero Section -->
        <section class="hero" style="margin-top: 60px; min-height: 50vh">
            <div class="particles"></div>
            <div class="hero-content" style="grid-template-columns: 1fr">
                <div class="hero-text" style="text-align: center">
                    <h1 class="hero-title">Galleria Fotografica</h1>
                    <p class="hero-subtitle">
                        La Bellezza di Vigevano e dei Bersaglieri
                    </p>
                </div>
            </div>
        </section>

        <!-- Gallery Content -->
        <section class="about">
            <div class="container">
                <div class="section-header">
                    <h2>Vigevano - Testimonianze Visive</h2>
                    <div class="divider"></div>
                    <p
                        style="
                            color: var(--text-light);
                            font-size: 1.05rem;
                            margin-top: 1rem;
                            max-width: 600px;
                            margin-left: auto;
                            margin-right: auto;
                        "
                    >
                        Scopri la magnificenza di Vigevano attraverso queste
                        immagini suggestive. Luoghi storici, architetture
                        affascinanti e tradizioni che raccontano la storia della
                        città che ospiterà il Raduno 2027.
                    </p>
                </div>

                <?php if ($gallerySuccess !== ''): ?>
                    <p class="gallery-admin-message" role="status"><?= galleryEscape($gallerySuccess) ?></p>
                <?php endif; ?>
                <?php if ($galleryError !== ''): ?>
                    <p class="gallery-admin-message gallery-admin-error" role="alert"><?= galleryEscape($galleryError) ?></p>
                <?php endif; ?>

                <div class="gallery-grid">
                    <?php foreach ($galleryPosts as $post): ?>
                        <?php foreach (($post['files'] ?? []) as $photo): ?>
                            <?php
                            $caption = is_string($post['caption'] ?? null) ? $post['caption'] : 'Foto del Raduno';
                            $photoUrl = 'gallery-uploads/' . rawurlencode(basename((string) $photo));
                            ?>
                            <div class="gallery-uploaded-card">
                                <div class="gallery-item" onclick="openModal(this)">
                                    <img src="<?= galleryEscape($photoUrl) ?>" alt="<?= galleryEscape($caption) ?>" loading="lazy" />
                                    <div class="gallery-overlay">
                                        <div class="gallery-text">
                                            <h3><?= galleryEscape($caption) ?></h3>
                                        </div>
                                    </div>
                                </div>
                                <p class="gallery-uploaded-caption"><?= galleryEscape($caption) ?></p>
                            </div>
                        <?php endforeach; ?>
                    <?php endforeach; ?>

                    <div class="gallery-item" onclick="openModal(this)">
                        <img
                            src="../immagini/vigevano_02.jpg"
                            alt="Chiesa della Madonna di Pompei"
                        />
                        <div class="gallery-overlay">
                            <div class="gallery-text">
                                <h3>Chiesa della Madonna di Pompei</h3>
                                <p>Capolavoro di Spirito Maria Chiappetta</p>
                            </div>
                        </div>
                    </div>

                    <div class="gallery-item" onclick="openModal(this)">
                        <img
                            src="../immagini/vigevano_07.jpg"
                            alt="Castello e Torre del Bramante"
                        />
                        <div class="gallery-overlay">
                            <div class="gallery-text">
                                <h3>Castello Sforzesco e Torre del Bramante</h3>
                                <p>Armonia Architetturale Storica</p>
                            </div>
                        </div>
                    </div>

                    <div class="gallery-item" onclick="openModal(this)">
                        <img
                            src="../immagini/vigevano_08.jpg"
                            alt="Castello Sforzesco e Ponte con Loggia"
                        />
                        <div class="gallery-overlay">
                            <div class="gallery-text">
                                <h3>Castello Sforzesco e Ponte Aereo</h3>
                                <p>Dettagli Architettonici Medievali</p>
                            </div>
                        </div>
                    </div>

                    <div class="gallery-item" onclick="openModal(this)">
                        <img
                            src="../immagini/vigevano_09.jpg"
                            alt="Torre del Bramante"
                        />
                        <div class="gallery-overlay">
                            <div class="gallery-text">
                                <h3>Torre del Bramante</h3>
                                <p>Icona di Vigevano - 75 Metri di Storia</p>
                            </div>
                        </div>
                    </div>

                    <div class="gallery-item" onclick="openModal(this)">
                        <img
                            src="../immagini/vigevano_11.jpg"
                            alt="Piazza Ducale - Pavimentazione Storica"
                        />
                        <div class="gallery-overlay">
                            <div class="gallery-text">
                                <h3>Piazza Ducale - Pavimentazione Storica</h3>
                                <p>Serizzo e Ciottoli dell'Ottocento</p>
                            </div>
                        </div>
                    </div>

                    <div class="gallery-item" onclick="openModal(this)">
                        <img
                            src="../immagini/piazza-ducale-vigevano.jpg"
                            alt="Piazza Ducale - Rinascimento"
                        />
                        <div class="gallery-overlay">
                            <div class="gallery-text">
                                <h3>Piazza Ducale</h3>
                                <p>
                                    Capolavoro Rinascimentale di Ludovico il
                                    Moro
                                </p>
                            </div>
                        </div>
                    </div>
                    <div class="gallery-item" onclick="openModal(this)">
                        <img
                            src="../immagini/vigevano_15.jpg"
                            alt="Cattedrale di Sant'Ambrogio"
                        />
                        <div class="gallery-overlay">
                            <div class="gallery-text">
                                <h3>Cattedrale di Sant'Ambrogio</h3>
                                <p>Capolavoro Barocco di Juan Caramuel</p>
                            </div>
                        </div>
                    </div>

                    <div class="gallery-item" onclick="openModal(this)">
                        <img
                            src="../immagini/vigevano_16.jpg"
                            alt="Presbiterio Duomo Sant'Ambrogio"
                        />
                        <div class="gallery-overlay">
                            <div class="gallery-text">
                                <h3>Presbiterio del Duomo</h3>
                                <p>Restauro Ottocentesco</p>
                            </div>
                        </div>
                    </div>

                    <div class="gallery-item" onclick="openModal(this)">
                        <img
                            src="../immagini/vigevano_28.jpg"
                            alt="Chiesa di San Pietro Martire"
                        />
                        <div class="gallery-overlay">
                            <div class="gallery-text">
                                <h3>Chiesa di San Pietro Martire</h3>
                                <p>Gotico Lombardo</p>
                            </div>
                        </div>
                    </div>
                    <p
                        style="
                            grid-column: 1 / -1;
                            color: var(--primary-color);
                            font-size: 0.95rem;
                            margin: -1rem 0 0;
                            font-weight: 500;
                        "
                    >
                        Fotografie di
                        <a
                            href="https://www.paesaggioitaliano.eu/lombardia/vigevano"
                            target="_blank"
                            rel="follow"
                            style="
                                color: var(--primary-color);
                                text-decoration: underline;
                            "
                            >Leonardo Bellotti - Paesaggio Italiano</a
                        >
                    </p>
                </div>
                    <details class="gallery-admin">
                        <summary><?= !empty($_SESSION['gallery_authenticated']) ? 'Area riservata: gestione foto' : 'Area riservata' ?></summary>
                        <?php if (!empty($_SESSION['gallery_authenticated'])): ?>
                            <h3>Aggiungi foto alla galleria</h3>
                            <form method="post" enctype="multipart/form-data">
                                <input type="hidden" name="csrf_token" value="<?= galleryEscape($_SESSION['gallery_csrf']) ?>" />
                                <input type="hidden" name="action" value="upload" />
                                <label>
                                    Testo o didascalia
                                    <textarea name="caption" rows="3" maxlength="500" required></textarea>
                                </label>
                                <label>
                                    Seleziona le foto (massimo 10, 8 MB ciascuna)
                                    <input
                                        type="file"
                                        name="photos[]"
                                        accept="image/jpeg,image/png,image/webp,image/gif"
                                        multiple
                                        required
                                    />
                                </label>
                                <button type="submit">Carica le foto</button>
                            </form>
                            <form method="post">
                                <input type="hidden" name="csrf_token" value="<?= galleryEscape($_SESSION['gallery_csrf']) ?>" />
                                <input type="hidden" name="action" value="logout" />
                                <button type="submit">Esci dall’area di caricamento</button>
                            </form>

                            <h3>Modifica o cancella le foto caricate</h3>
                            <?php if ($galleryPosts === []): ?>
                                <p>Non ci sono ancora foto caricate da gestire.</p>
                            <?php else: ?>
                                <div class="gallery-manage-list">
                                    <?php foreach ($galleryPosts as $postIndex => $post): ?>
                                        <?php foreach ($post['files'] as $photo): ?>
                                            <?php $photoUrl = 'gallery-uploads/' . rawurlencode(basename($photo)); ?>
                                            <article class="gallery-manage-item">
                                                <img src="<?= galleryEscape($photoUrl) ?>" alt="<?= galleryEscape($post['caption']) ?>" loading="lazy" />
                                                <div>
                                                    <form method="post" enctype="multipart/form-data">
                                                        <input type="hidden" name="csrf_token" value="<?= galleryEscape($_SESSION['gallery_csrf']) ?>" />
                                                        <input type="hidden" name="action" value="update-photo" />
                                                        <input type="hidden" name="post_index" value="<?= (int) $postIndex ?>" />
                                                        <input type="hidden" name="photo_filename" value="<?= galleryEscape(basename($photo)) ?>" />
                                                        <label>
                                                            Testo o didascalia
                                                            <textarea name="caption" rows="2" maxlength="500" required><?= galleryEscape($post['caption']) ?></textarea>
                                                        </label>
                                                        <label>
                                                            Sostituisci la foto (facoltativo)
                                                            <input
                                                                type="file"
                                                                name="replacement"
                                                                accept="image/jpeg,image/png,image/webp,image/gif"
                                                            />
                                                        </label>
                                                        <button type="submit">Salva modifiche</button>
                                                    </form>
                                                    <form method="post" onsubmit="return confirm('Vuoi cancellare definitivamente questa foto?');">
                                                        <input type="hidden" name="csrf_token" value="<?= galleryEscape($_SESSION['gallery_csrf']) ?>" />
                                                        <input type="hidden" name="action" value="delete-photo" />
                                                        <input type="hidden" name="post_index" value="<?= (int) $postIndex ?>" />
                                                        <input type="hidden" name="photo_filename" value="<?= galleryEscape(basename($photo)) ?>" />
                                                        <button class="gallery-delete-button" type="submit">Cancella foto</button>
                                                    </form>
                                                </div>
                                            </article>
                                        <?php endforeach; ?>
                                    <?php endforeach; ?>
                                </div>
                            <?php endif; ?>
                        <?php else: ?>
                            <h3>Caricamento foto</h3>
                            <form method="post">
                                <input type="hidden" name="csrf_token" value="<?= galleryEscape($_SESSION['gallery_csrf']) ?>" />
                                <input type="hidden" name="action" value="login" />
                                <label>
                                    Password per aggiungere foto
                                    <input type="password" name="password" autocomplete="current-password" required />
                                </label>
                                <button type="submit">Accedi</button>
                            </form>
                        <?php endif; ?>
                    </details>
            </div>
        </section>

        <!-- Call to Action -->
        <section class="cta-section">
            <div class="cta-content">
                <h2>Scopri Vigevano</h2>
                <p>
                    Una città ricca di storia, arte e tradizione che vi aspetta
                    per il Raduno 2027.
                </p>
                <div class="cta-buttons">
                    <a href="about.html" class="btn-primary">Scopri di Più</a>
                    <a href="contact.html" class="btn-secondary">Contattaci</a>
                </div>
            </div>
        </section>

        <!-- Modal -->
        <div id="imageModal" class="modal">
            <span class="modal-close" onclick="closeModal()">&times;</span>
            <div class="modal-content">
                <img id="modalImage" src="" alt="" />
                <div class="modal-caption" id="modalCaption"></div>
            </div>
        </div>

        <!-- Footer -->
        <footer class="footer">
            <div class="footer-content">
                <div class="footer-section">
                    <h4>Raduno Nazionale Bersaglieri 2027</h4>
                    <p>Vigevano - Maggio 2027</p>
                </div>
                <div class="footer-section">
                    <h4>Link Utili</h4>
                    <ul>
                        <li><a href="about.html">Chi Siamo</a></li>
                        <li><a href="program.html">Programma</a></li>
                        <li><a href="fanfare.html">Fanfare</a></li>
                        <li><a href="gallery.php">Galleria</a></li>
                        <li><a href="contact.html">Contatti</a></li>
                    </ul>
                </div>
                <div class="footer-section">
                    <h4>Contatti</h4>
                    <p>
                        Email:
                        <a
                            href="mailto:info@radunobersaglieri2027.com"
                            style="
                                color: var(--primary-color);
                                text-decoration: none;
                            "
                            >info@radunobersaglieri2027.com</a
                        >
                    </p>
                </div>
            </div>
            <div class="footer-bottom">
                <p>
                    &copy; 2026 Raduno Nazionale Bersaglieri 2027. Tutti i
                    diritti riservati.
                </p>
            </div>
        </footer>

        <script src="../js/script.js"></script>
        <script>
            function openModal(element) {
                const modal = document.getElementById("imageModal");
                const modalImage = document.getElementById("modalImage");
                const modalCaption = document.getElementById("modalCaption");

                const img = element.querySelector("img");
                const caption = element.querySelector(".gallery-text h3");

                modalImage.src = img.src;
                modalCaption.textContent = caption.textContent;
                modal.style.display = "block";
                document.body.style.overflow = "hidden";
            }

            function closeModal() {
                const modal = document.getElementById("imageModal");
                modal.style.display = "none";
                document.body.style.overflow = "auto";
            }

            // Close modal when clicking outside the image
            document
                .getElementById("imageModal")
                .addEventListener("click", function (event) {
                    if (event.target === this) {
                        closeModal();
                    }
                });

            // Close modal on Escape key
            document.addEventListener("keydown", function (event) {
                if (event.key === "Escape") {
                    closeModal();
                }
            });
        </script>
        <script src="../js/hide-botpress-branding.js"></script>
        <!-- Photo Credit Footer -->
        <footer
            style="
                text-align: center;
                padding: 2rem 1rem;
                background-color: #f5f5f5;
                border-top: 1px solid #ddd;
                margin-top: 3rem;
            "
        >
            <p style="margin: 0; color: #666; font-size: 0.9rem">
                <a
                    href="https://www.paesaggioitaliano.eu/"
                    target="_blank"
                    rel="noopener noreferrer"
                    style="color: #0066cc; text-decoration: none"
                    >Foto di Vigevano concesse da Leonardo Bellotti</a
                >
            </p>
        </footer>
    </body>
</html>
