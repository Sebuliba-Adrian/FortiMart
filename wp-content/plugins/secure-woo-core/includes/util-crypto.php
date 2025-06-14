<?php
/**
 * Cryptographic Utilities.
 *
 * This file provides low-level cryptographic helper functions used
 * by the token service and other security components.
 *
 * Functions:
 * - swc_base64url_encode: URL-safe base64 encoding
 * - swc_base64url_decode: URL-safe base64 decoding
 * - swc_timing_safe_equals: Constant-time string comparison
 *
 * Security Considerations:
 * - Base64URL encoding is used for tokens in URLs
 * - Timing-safe comparison prevents side-channel attacks
 * - All functions use PHP built-in crypto primitives
 *
 * @package SecureWooCore
 * @since 1.0.0
 */

if (!defined('ABSPATH')) {
    exit;
}

/**
 * Encode data using URL-safe Base64.
 *
 * Standard Base64 uses + and / which have special meaning in URLs.
 * Base64URL replaces these with - and _ and removes padding.
 *
 * This encoding is used in JWTs and our HMAC tokens.
 *
 * @param string $data Binary or string data to encode.
 * @return string URL-safe Base64 encoded string.
 */
function swc_base64url_encode($data) {
    // Encode to standard Base64
    $base64 = base64_encode($data);

    // Replace + with -, / with _, and remove = padding
    return rtrim(strtr($base64, '+/', '-_'), '=');
}

/**
 * Decode URL-safe Base64 data.
 *
 * Handles missing padding by calculating required = characters.
 * Reverses the character substitutions from encoding.
 *
 * @param string $data URL-safe Base64 encoded string.
 * @return string|false Decoded data or false on failure.
 */
function swc_base64url_decode($data) {
    // Calculate and add missing padding
    $remainder = strlen($data) % 4;
    if ($remainder) {
        $data .= str_repeat('=', 4 - $remainder);
    }

    // Reverse character substitutions and decode
    return base64_decode(strtr($data, '-_', '+/'));
}

/**
 * Compare two strings in constant time.
 *
 * Standard string comparison (===) is vulnerable to timing attacks:
 * it returns early when a mismatch is found. An attacker can
 * measure response times to guess characters one by one.
 *
 * This function compares every byte regardless of mismatches,
 * making the comparison time independent of content.
 *
 * When to use:
 * - HMAC signature verification
 * - Token comparison
 * - Any security-sensitive string comparison
 *
 * @param string $a First string (expected value).
 * @param string $b Second string (user-provided value).
 * @return bool True if strings are equal.
 */
function swc_timing_safe_equals($a, $b) {
    // PHP's hash_equals() provides constant-time comparison
    // Available since PHP 5.6.0
    return hash_equals($a, $b);
}
