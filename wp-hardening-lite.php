<?php
/**
 * Plugin Name: WP Hardening Lite
 * Description: Small, dependency-free hardening for WordPress: hides user enumeration, disables XML-RPC, limits failed logins, generic login errors and security headers.
 * Version:     1.0.0
 * Author:      HermitWeb
 * Author URI:  https://hermitweb.ir/
 * License:     MIT
 * Plugin URI:  https://github.com/amissboy/wp-hardening-lite
 *
 * Install as a must-use plugin: copy this file to wp-content/mu-plugins/
 * Every feature can be turned off in wp-config.php, e.g.:
 *     define( 'WPHL_DISABLE_XMLRPC', false );
 */

defined( 'ABSPATH' ) || exit;

foreach ( array(
	'WPHL_HIDE_USERS'      => true,  // block /wp-json/wp/v2/users and ?author=N for visitors
	'WPHL_DISABLE_XMLRPC'  => true,  // turn off xmlrpc.php methods
	'WPHL_LIMIT_LOGIN'     => true,  // lock an IP after too many failed logins
	'WPHL_MAX_FAILS'       => 8,     // failed attempts allowed ...
	'WPHL_LOCK_MINUTES'    => 15,    // ... within / lock duration (minutes)
	'WPHL_GENERIC_ERRORS'  => true,  // same error for wrong user or wrong password
	'WPHL_HEADERS'         => true,  // basic security headers
	'WPHL_HIDE_VERSION'    => true,  // remove the WordPress version from the page source
	'WPHL_CLIENT_IP_HEADER' => '',   // e.g. 'HTTP_CF_CONNECTING_IP' behind Cloudflare / ArvanCloud
) as $wphl_const => $wphl_default ) {
	if ( ! defined( $wphl_const ) ) {
		define( $wphl_const, $wphl_default );
	}
}

/** Client IP. Only trusts a proxy header when explicitly configured. */
function wphl_client_ip() {
	$ip = isset( $_SERVER['REMOTE_ADDR'] ) ? $_SERVER['REMOTE_ADDR'] : '';
	if ( WPHL_CLIENT_IP_HEADER && ! empty( $_SERVER[ WPHL_CLIENT_IP_HEADER ] ) ) {
		$first = trim( explode( ',', $_SERVER[ WPHL_CLIENT_IP_HEADER ] )[0] );
		if ( filter_var( $first, FILTER_VALIDATE_IP ) ) {
			$ip = $first;
		}
	}
	return $ip;
}

/* 1. User enumeration ---------------------------------------------------- */
if ( WPHL_HIDE_USERS ) {
	add_filter( 'rest_endpoints', function ( $endpoints ) {
		if ( ! is_user_logged_in() ) {
			foreach ( array_keys( $endpoints ) as $route ) {
				if ( 0 === strpos( $route, '/wp/v2/users' ) ) {
					unset( $endpoints[ $route ] );
				}
			}
		}
		return $endpoints;
	} );

	add_action( 'template_redirect', function () {
		if ( is_author() && ! is_user_logged_in() ) {
			wp_safe_redirect( home_url( '/' ), 301 );
			exit;
		}
	} );

	// Users are also listed in the core sitemap.
	add_filter( 'wp_sitemaps_add_provider', function ( $provider, $name ) {
		return 'users' === $name ? false : $provider;
	}, 10, 2 );
}

/* 2. XML-RPC ------------------------------------------------------------- */
if ( WPHL_DISABLE_XMLRPC ) {
	add_filter( 'xmlrpc_enabled', '__return_false' );
	add_filter( 'xmlrpc_methods', '__return_empty_array' );
	add_filter( 'wp_headers', function ( $headers ) {
		unset( $headers['X-Pingback'] );
		return $headers;
	} );
	remove_action( 'wp_head', 'rsd_link' );
}

/* 3. Limit failed logins ------------------------------------------------- */
if ( WPHL_LIMIT_LOGIN ) {
	add_filter( 'authenticate', function ( $user, $username ) {
		if ( ! $username ) {
			return $user;
		}
		$fails = (int) get_transient( 'wphl_fail_' . md5( wphl_client_ip() ) );
		if ( $fails >= WPHL_MAX_FAILS ) {
			return new WP_Error(
				'wphl_locked',
				sprintf( 'Too many failed login attempts. Try again in %d minutes.', (int) WPHL_LOCK_MINUTES )
			);
		}
		return $user;
	}, 30, 2 );

	add_action( 'wp_login_failed', function () {
		$key = 'wphl_fail_' . md5( wphl_client_ip() );
		set_transient( $key, (int) get_transient( $key ) + 1, (int) WPHL_LOCK_MINUTES * MINUTE_IN_SECONDS );
	} );

	add_action( 'wp_login', function () {
		delete_transient( 'wphl_fail_' . md5( wphl_client_ip() ) );
	} );
}

/* 4. Generic login errors ------------------------------------------------ */
if ( WPHL_GENERIC_ERRORS ) {
	add_filter( 'login_errors', function ( $error ) {
		global $errors;
		if ( is_wp_error( $errors ) && in_array( 'wphl_locked', $errors->get_error_codes(), true ) ) {
			return $error;
		}
		return '<strong>Error:</strong> The username or password is incorrect.';
	} );
}

/* 5. Security headers ---------------------------------------------------- */
if ( WPHL_HEADERS ) {
	add_action( 'send_headers', function () {
		header( 'X-Content-Type-Options: nosniff' );
		header( 'X-Frame-Options: SAMEORIGIN' );
		header( 'Referrer-Policy: strict-origin-when-cross-origin' );
		header( 'Permissions-Policy: camera=(), microphone=(), geolocation=()' );
		if ( is_ssl() ) {
			header( 'Strict-Transport-Security: max-age=31536000' );
		}
	} );
}

/* 6. Hide version -------------------------------------------------------- */
if ( WPHL_HIDE_VERSION ) {
	remove_action( 'wp_head', 'wp_generator' );
	add_filter( 'the_generator', '__return_empty_string' );
}
