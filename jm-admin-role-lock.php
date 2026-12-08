<?php
/**
 * Plugin Name: JM Admin Role Lock
 * Description: Keeps the Administrator role limited to users who already have it. Existing administrators stay administrators. No one else can be promoted or created as an administrator, and a direct database edit is reverted on the next request.
 * Version: 1.1.0
 * Author: Jose Mortellaro
 * Author URI: https://josemortellaro.com
 * License: GPLv2 or later
 * License URI: https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain: jm-admin-role-lock
 * Requires at least: 5.0
 * Requires PHP: 7.2
 *
 * @package JM_Admin_Role_Lock
 */

defined( 'ABSPATH' ) || exit;

/**
 * Register the guards as late as possible so a later callback cannot put the role back.
 */
function arl_register_guards() {
	remove_filter( 'update_user_metadata', 'arl_guard_capabilities_meta', PHP_INT_MAX );
	remove_filter( 'add_user_metadata', 'arl_guard_capabilities_meta', PHP_INT_MAX );
	remove_filter( 'update_user_metadata_by_mid', 'arl_guard_capabilities_meta_by_id', PHP_INT_MAX );
	remove_filter( 'editable_roles', 'arl_filter_editable_roles', PHP_INT_MAX );
	remove_filter( 'option_default_role', 'arl_filter_default_role', PHP_INT_MAX );
	remove_filter( 'pre_update_option_default_role', 'arl_block_default_role_update', PHP_INT_MAX );
	remove_filter( 'user_has_cap', 'arl_filter_user_has_cap', PHP_INT_MAX );

	add_filter( 'update_user_metadata', 'arl_guard_capabilities_meta', PHP_INT_MAX, 4 );
	add_filter( 'add_user_metadata', 'arl_guard_capabilities_meta', PHP_INT_MAX, 4 );
	add_filter( 'update_user_metadata_by_mid', 'arl_guard_capabilities_meta_by_id', PHP_INT_MAX, 4 );
	add_filter( 'editable_roles', 'arl_filter_editable_roles', PHP_INT_MAX );
	add_filter( 'option_default_role', 'arl_filter_default_role', PHP_INT_MAX );
	add_filter( 'pre_update_option_default_role', 'arl_block_default_role_update', PHP_INT_MAX, 2 );
	add_filter( 'user_has_cap', 'arl_filter_user_has_cap', PHP_INT_MAX, 4 );
}

arl_register_guards();
add_action( 'wp_loaded', 'arl_register_guards', PHP_INT_MAX );
add_action( 'plugins_loaded', 'arl_reconcile_database_administrators', PHP_INT_MIN );
register_activation_hook( __FILE__, 'arl_activate' );

/**
 * Replace a stored Administrator default role on the sites where the plugin is activated.
 *
 * @param bool $network_wide Whether the plugin is being network-activated.
 */
function arl_activate( $network_wide = false ) {
	if ( is_multisite() && $network_wide ) {
		$site_ids = get_sites(
			array(
				'fields' => 'ids',
				'number' => 0,
			)
		);
		foreach ( $site_ids as $site_id ) {
			switch_to_blog( (int) $site_id );
			arl_fix_default_role_option();
			arl_reconcile_database_administrators();
			restore_current_blog();
		}
		return;
	}

	arl_fix_default_role_option();
	arl_reconcile_database_administrators();
}

/**
 * Persist Subscriber when the stored default role is Administrator.
 */
function arl_fix_default_role_option() {
	remove_filter( 'option_default_role', 'arl_filter_default_role', PHP_INT_MAX );
	remove_filter( 'pre_update_option_default_role', 'arl_block_default_role_update', PHP_INT_MAX );

	if ( 'administrator' === get_option( 'default_role' ) ) {
		update_option( 'default_role', arl_safe_default_role() );
	}

	add_filter( 'option_default_role', 'arl_filter_default_role', PHP_INT_MAX );
	add_filter( 'pre_update_option_default_role', 'arl_block_default_role_update', PHP_INT_MAX, 2 );
}

/**
 * Block capability meta that would grant Administrator to someone who does not have it.
 *
 * @param mixed  $check      Short-circuit value.
 * @param int    $user_id    User ID.
 * @param string $meta_key   Meta key.
 * @param mixed  $meta_value Meta value.
 * @return mixed
 */
function arl_guard_capabilities_meta( $check, $user_id, $meta_key, $meta_value ) {
	if ( arl_bypass() || ! arl_is_capabilities_key( $meta_key ) ) {
		return $check;
	}

	$blocked = arl_block_new_administrator( (int) $user_id, $meta_key, $meta_value );
	if ( null === $blocked ) {
		return $check;
	}

	return $blocked;
}

/**
 * Block the same grant when usermeta is updated by row ID.
 *
 * @param mixed        $check      Short-circuit value.
 * @param int          $meta_id    User meta row ID.
 * @param mixed        $meta_value New meta value.
 * @param string|false $meta_key   New meta key, or false to keep the current one.
 * @return mixed
 */
function arl_guard_capabilities_meta_by_id( $check, $meta_id, $meta_value, $meta_key ) {
	if ( arl_bypass() ) {
		return $check;
	}

	$meta = get_metadata_by_mid( 'user', $meta_id );
	if ( ! is_object( $meta ) ) {
		return $check;
	}

	$key = ( is_string( $meta_key ) && '' !== $meta_key ) ? $meta_key : ( isset( $meta->meta_key ) ? $meta->meta_key : '' );
	if ( ! arl_is_capabilities_key( $key ) ) {
		return $check;
	}

	$user_id = isset( $meta->user_id ) ? (int) $meta->user_id : 0;
	$blocked = arl_block_new_administrator( $user_id, $key, $meta_value );
	if ( null === $blocked ) {
		return $check;
	}

	return $blocked;
}

/**
 * Keep the stored role when a write would newly grant Administrator.
 *
 * Returning true tells WordPress the write is done. The Administrator value is not stored.
 * A user with no role yet receives Subscriber instead.
 *
 * @param int    $user_id    User ID.
 * @param string $meta_key   Capabilities meta key.
 * @param mixed  $meta_value Proposed capabilities.
 * @return true|null True when the grant was blocked, null when the write may continue.
 */
function arl_block_new_administrator( $user_id, $meta_key, $meta_value ) {
	$caps = arl_normalize_caps( $meta_value );
	if ( null === $caps || ! arl_caps_grant_administrator( $caps ) ) {
		return null;
	}

	if ( $user_id <= 0 ) {
		return true;
	}

	$stored   = arl_get_stored_caps( $user_id, $meta_key );
	$tampered = arl_caps_grant_administrator( $stored ) && ! arl_id_is_allowed_administrator( $user_id, $meta_key );
	if ( arl_caps_grant_administrator( $stored ) && ! $tampered ) {
		arl_remember_stored_administrator( $user_id, $meta_key, true );
		return null;
	}

	if ( $tampered ) {
		unset( $stored['administrator'] );
	}

	$needs_write = $tampered || ! arl_caps_include_role( $stored );
	if ( ! arl_caps_include_role( $stored ) ) {
		$stored = array_merge( arl_fallback_caps(), $stored );
	}

	arl_remember_stored_administrator( $user_id, $meta_key, false );
	arl_sync_user_objects( $user_id, $stored );
	if ( $needs_write && array() !== $stored ) {
		arl_write_caps( $user_id, $meta_key, $stored );
	}

	static $notifying = false;
	if ( ! $notifying ) {
		$notifying = true;
		/**
		 * Fires when Administrator was refused for a user who did not already have it.
		 *
		 * @param int    $user_id  User ID.
		 * @param string $meta_key Capabilities meta key.
		 */
		do_action( 'jm_admin_role_lock_blocked', $user_id, $meta_key );
		$notifying = false;
	}

	return true;
}

/**
 * Hide Administrator in role lists unless the user being edited already has it.
 *
 * @param array $roles Editable roles.
 * @return array
 */
function arl_filter_editable_roles( $roles ) {
	if ( ! is_array( $roles ) || ! isset( $roles['administrator'] ) ) {
		return $roles;
	}

	$user_id = arl_requested_user_id();
	if ( $user_id && arl_user_is_stored_administrator( $user_id ) ) {
		return $roles;
	}

	unset( $roles['administrator'] );
	return $roles;
}

/**
 * Never expose Administrator as the default role for new accounts.
 *
 * @param mixed $value Stored default role.
 * @return mixed
 */
function arl_filter_default_role( $value ) {
	if ( 'administrator' === $value ) {
		return arl_safe_default_role();
	}
	return $value;
}

/**
 * Refuse saving Administrator as the default role.
 *
 * @param mixed $value     Proposed default role.
 * @param mixed $old_value Previous default role.
 * @return mixed
 */
function arl_block_default_role_update( $value, $old_value ) {
	if ( 'administrator' !== $value ) {
		return $value;
	}
	if ( is_string( $old_value ) && '' !== $old_value && 'administrator' !== $old_value ) {
		return $old_value;
	}
	return arl_safe_default_role();
}

/**
 * Drop Administrator from the current request when it is not stored for that user.
 *
 * @param bool[]   $allcaps All capabilities.
 * @param string[] $caps    Required primitive capabilities.
 * @param array    $args    Capability check arguments.
 * @param WP_User  $user    User object.
 * @return bool[]
 */
function arl_filter_user_has_cap( $allcaps, $caps, $args, $user ) {
	if ( arl_bypass() || arl_is_reading_stored_caps() || arl_is_rebuilding_caps() || ! ( $user instanceof WP_User ) ) {
		return $allcaps;
	}

	$has_role = ( is_array( $user->caps ) && ! empty( $user->caps['administrator'] ) ) || ! empty( $allcaps['administrator'] );
	if ( ! $has_role ) {
		return $allcaps;
	}

	$key = is_string( $user->cap_key ) ? $user->cap_key : '';
	if ( ! arl_is_capabilities_key( $key ) ) {
		return $allcaps;
	}

	if ( arl_user_is_stored_administrator( $user->ID, $key ) ) {
		return $allcaps;
	}

	arl_reading_stored_caps( true );
	$stored = arl_get_stored_caps( $user->ID, $key );
	arl_reading_stored_caps( false );

	if ( ! arl_id_is_allowed_administrator( $user->ID, $key ) ) {
		unset( $stored['administrator'] );
		if ( ! arl_caps_include_role( $stored ) ) {
			$stored = array_merge( arl_fallback_caps(), $stored );
		}
	}

	$user->caps = $stored;
	arl_rebuilding_caps( true );
	try {
		$rebuilt = $user->get_role_caps();
	} finally {
		arl_rebuilding_caps( false );
	}
	return is_array( $rebuilt ) ? $rebuilt : $allcaps;
}

/**
 * User ID from the profile screen or a users REST route.
 *
 * @return int
 */
function arl_requested_user_id() {
	$user_id = 0;

	// phpcs:disable WordPress.Security.NonceVerification.Recommended -- Read-only user ID of the screen being viewed. Core checks the profile nonce before saving.
	if ( isset( $_REQUEST['user_id'] ) && is_scalar( $_REQUEST['user_id'] ) ) {
		$user_id = absint( wp_unslash( $_REQUEST['user_id'] ) );
	}
	// phpcs:enable WordPress.Security.NonceVerification.Recommended

	if ( $user_id > 0 ) {
		return $user_id;
	}

	$route = '';
	if ( isset( $GLOBALS['wp']->query_vars['rest_route'] ) && is_string( $GLOBALS['wp']->query_vars['rest_route'] ) ) {
		$route = $GLOBALS['wp']->query_vars['rest_route'];
	} elseif ( defined( 'REST_REQUEST' ) && REST_REQUEST && isset( $_SERVER['REQUEST_URI'] ) ) {
		$route = sanitize_text_field( wp_unslash( $_SERVER['REQUEST_URI'] ) );
	}

	if ( '' !== $route && preg_match( '#/users/(\d+)(?:/|\?|$)#', $route, $matches ) ) {
		return (int) $matches[1];
	}

	return 0;
}

/**
 * Whether the capabilities stored for this site include Administrator.
 *
 * @param int         $user_id  User ID.
 * @param string|null $meta_key Capabilities meta key. Defaults to the current site.
 * @return bool
 */
function arl_user_is_stored_administrator( $user_id, $meta_key = null ) {
	global $wpdb;

	$user_id = (int) $user_id;
	if ( $user_id <= 0 ) {
		return false;
	}
	if ( ! is_string( $meta_key ) || ! arl_is_capabilities_key( $meta_key ) ) {
		$meta_key = $wpdb->get_blog_prefix() . 'capabilities';
	}

	$cached = arl_remember_stored_administrator( $user_id, $meta_key );
	if ( is_bool( $cached ) ) {
		return $cached;
	}

	arl_reading_stored_caps( true );
	$stored = arl_get_stored_caps( $user_id, $meta_key );
	arl_reading_stored_caps( false );

	$is_admin = arl_caps_grant_administrator( $stored ) && arl_id_is_allowed_administrator( $user_id, $meta_key );
	arl_remember_stored_administrator( $user_id, $meta_key, $is_admin );
	return $is_admin;
}

/**
 * Remember a stored-administrator lookup for the rest of the request.
 *
 * @param int         $user_id  User ID.
 * @param string      $meta_key Capabilities meta key.
 * @param bool|null   $set      Value to store, or null to read.
 * @return bool|null
 */
function arl_remember_stored_administrator( $user_id, $meta_key, $set = null ) {
	static $cache = array();
	$key          = (int) $user_id . '|' . $meta_key;

	if ( is_bool( $set ) ) {
		$cache[ $key ] = $set;
		return $set;
	}
	if ( array_key_exists( $key, $cache ) ) {
		return $cache[ $key ];
	}
	return null;
}

/**
 * Read or toggle the guard used while loading stored capabilities.
 *
 * @param bool|null $set New state, or null to read.
 * @return bool
 */
function arl_reading_stored_caps( $set = null ) {
	static $reading = false;
	if ( is_bool( $set ) ) {
		$reading = $set;
	}
	return $reading;
}

/**
 * Whether stored capabilities are currently being read.
 *
 * @return bool
 */
function arl_is_reading_stored_caps() {
	return arl_reading_stored_caps();
}

/**
 * Read or toggle the guard around rebuilding a user object from stored roles.
 *
 * @param bool|null $set New state, or null to read.
 * @return bool
 */
function arl_rebuilding_caps( $set = null ) {
	static $rebuilding = false;
	if ( is_bool( $set ) ) {
		$rebuilding = $set;
	}
	return $rebuilding;
}

/**
 * Whether a user object is currently being rebuilt from stored roles.
 *
 * @return bool
 */
function arl_is_rebuilding_caps() {
	return arl_rebuilding_caps();
}

/**
 * Internal writes of a replacement role must not be blocked again.
 *
 * @param bool|null $set New state, or null to read.
 * @return bool
 */
function arl_bypass( $set = null ) {
	static $bypass = false;
	if ( is_bool( $set ) ) {
		$bypass = $set;
	}
	return $bypass;
}

/**
 * Whether a meta key is a per-site capabilities key.
 *
 * @param mixed $meta_key Meta key.
 * @return bool
 */
function arl_is_capabilities_key( $meta_key ) {
	global $wpdb;

	if ( ! is_string( $meta_key ) || '' === $meta_key ) {
		return false;
	}

	$prefix = preg_quote( $wpdb->base_prefix, '/' );
	return 1 === preg_match( '/^' . $prefix . '(?:\d+_)?capabilities$/', $meta_key );
}

/**
 * Normalize a capabilities meta value to an array.
 *
 * @param mixed $meta_value Raw meta value.
 * @return array|null
 */
function arl_normalize_caps( $meta_value ) {
	if ( is_string( $meta_value ) ) {
		$meta_value = maybe_unserialize( $meta_value );
	}
	if ( ! is_array( $meta_value ) ) {
		return null;
	}
	return $meta_value;
}

/**
 * Whether a capabilities array grants the Administrator role.
 *
 * @param mixed $caps Capabilities.
 * @return bool
 */
function arl_caps_grant_administrator( $caps ) {
	return is_array( $caps ) && ! empty( $caps['administrator'] );
}

/**
 * Whether the capabilities include a role other than a bare custom cap.
 *
 * @param array $caps Capabilities.
 * @return bool
 */
function arl_caps_include_role( array $caps ) {
	if ( ! function_exists( 'wp_roles' ) ) {
		return array() !== $caps;
	}

	$roles = wp_roles();
	foreach ( $caps as $key => $grant ) {
		if ( $grant && $roles->is_role( $key ) ) {
			return true;
		}
	}
	return false;
}

/**
 * Capabilities currently stored for a user.
 *
 * @param int    $user_id  User ID.
 * @param string $meta_key Capabilities meta key.
 * @return array
 */
function arl_get_stored_caps( $user_id, $meta_key ) {
	$stored = get_metadata( 'user', (int) $user_id, $meta_key, true );
	if ( is_string( $stored ) ) {
		$stored = maybe_unserialize( $stored );
	}
	return is_array( $stored ) ? $stored : array();
}

/**
 * Role to give a new account when Administrator was requested.
 *
 * @return array
 */
function arl_fallback_caps() {
	$role = arl_safe_default_role();
	if ( '' === $role ) {
		return array();
	}
	return array( $role => true );
}

/**
 * A non-administrator role name, preferably Subscriber.
 *
 * @return string
 */
function arl_safe_default_role() {
	if ( ! function_exists( 'wp_roles' ) ) {
		return 'subscriber';
	}

	$roles = wp_roles();
	if ( isset( $roles->roles['subscriber'] ) ) {
		return 'subscriber';
	}
	foreach ( $roles->get_names() as $role => $name ) {
		if ( 'administrator' !== $role ) {
			return $role;
		}
	}
	return 'subscriber';
}

/**
 * Write capabilities without re-entering the guard.
 *
 * @param int    $user_id  User ID.
 * @param string $meta_key Capabilities meta key.
 * @param array  $caps     Capabilities to store.
 */
function arl_write_caps( $user_id, $meta_key, array $caps ) {
	arl_bypass( true );
	try {
		update_user_meta( $user_id, $meta_key, $caps );
	} finally {
		arl_bypass( false );
	}
}

/**
 * Put in-memory user objects back to the capabilities that were kept.
 *
 * @param int   $user_id User ID.
 * @param array $caps    Capabilities that remain stored.
 */
function arl_sync_user_objects( $user_id, array $caps ) {
	static $syncing = false;

	$user_id = (int) $user_id;
	if ( $user_id <= 0 || $syncing ) {
		return;
	}

	$syncing = true;
	$trace   = debug_backtrace( DEBUG_BACKTRACE_PROVIDE_OBJECT, 20 ); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_debug_backtrace -- Finds the WP_User object whose role change is being rolled back.
	foreach ( $trace as $frame ) {
		arl_assign_caps( isset( $frame['object'] ) ? $frame['object'] : null, $user_id, $caps );
	}

	if ( function_exists( 'wp_get_current_user' ) ) {
		arl_assign_caps( wp_get_current_user(), $user_id, $caps );
	}
	$syncing = false;
}

/**
 * Replace Administrator on one user object when it is the user being changed.
 *
 * @param mixed $user    Possible WP_User.
 * @param int   $user_id User ID being changed.
 * @param array $caps    Capabilities to keep.
 */
function arl_assign_caps( $user, $user_id, array $caps ) {
	if ( ! ( $user instanceof WP_User ) || (int) $user->ID !== (int) $user_id ) {
		return;
	}
	if ( ! is_array( $user->caps ) || empty( $user->caps['administrator'] ) ) {
		return;
	}
	if ( arl_caps_grant_administrator( $caps ) ) {
		return;
	}

	$user->caps = $caps;
	$user->get_role_caps();
}

/**
 * Remove Administrator from accounts that are not on the allowlist.
 *
 * The allowlist is administrators.json inside a jm-admin-role-lock folder in the
 * uploads directory, so a direct SQL change of wp_usermeta cannot add a new administrator.
 */
function arl_reconcile_database_administrators() {
	static $done = array();

	if ( function_exists( 'wp_installing' ) && wp_installing() ) {
		return;
	}

	$blog_id = (int) get_current_blog_id();
	if ( isset( $done[ $blog_id ] ) ) {
		return;
	}
	$done[ $blog_id ] = true;

	global $wpdb;
	$meta_key = $wpdb->get_blog_prefix( $blog_id ) . 'capabilities';
	$db_ids   = arl_database_administrator_ids( $meta_key );
	$allowed  = arl_allowed_ids_for_blog( $blog_id );

	if ( null === $allowed ) {
		arl_set_allowed_ids_for_blog( $blog_id, $db_ids );
		return;
	}

	$rogue = array_diff( $db_ids, $allowed );
	foreach ( $rogue as $user_id ) {
		arl_revoke_database_administrator( (int) $user_id, $meta_key );
	}

	$kept = arl_normalize_id_list( array_intersect( $allowed, $db_ids ) );
	if ( $kept !== $allowed ) {
		arl_set_allowed_ids_for_blog( $blog_id, $kept );
	}
}

/**
 * Delete an Administrator role that was written outside the allowlist.
 *
 * @param int    $user_id  User ID.
 * @param string $meta_key Capabilities meta key.
 */
function arl_revoke_database_administrator( $user_id, $meta_key ) {
	$caps = arl_database_capabilities( $user_id, $meta_key );
	unset( $caps['administrator'] );
	if ( ! arl_caps_include_role( $caps ) ) {
		$caps = array_merge( arl_fallback_caps(), $caps );
	}

	arl_remember_stored_administrator( $user_id, $meta_key, false );
	if ( array() !== $caps ) {
		arl_write_caps( $user_id, $meta_key, $caps );
	}
	arl_sync_user_objects( $user_id, $caps );
	if ( function_exists( 'clean_user_cache' ) ) {
		clean_user_cache( $user_id );
	}
}

/**
 * User IDs that currently have Administrator in the database.
 *
 * @param string $meta_key Capabilities meta key.
 * @return int[]
 */
function arl_database_administrator_ids( $meta_key ) {
	global $wpdb;

	$like = '%' . $wpdb->esc_like( '"administrator"' ) . '%';
	$rows = $wpdb->get_results( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- A role written with SQL must be read from the table, not from the user cache.
		$wpdb->prepare(
			"SELECT user_id, meta_value FROM {$wpdb->usermeta} WHERE meta_key = %s AND meta_value LIKE %s",
			$meta_key,
			$like
		)
	);

	$ids = array();
	foreach ( (array) $rows as $row ) {
		$caps = maybe_unserialize( $row->meta_value );
		if ( arl_caps_grant_administrator( $caps ) ) {
			$ids[] = (int) $row->user_id;
		}
	}
	return arl_normalize_id_list( $ids );
}

/**
 * Capabilities stored in the database, ignoring the object cache.
 *
 * @param int    $user_id  User ID.
 * @param string $meta_key Capabilities meta key.
 * @return array
 */
function arl_database_capabilities( $user_id, $meta_key ) {
	global $wpdb;

	$value = $wpdb->get_var( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- A role written with SQL must be read from the table, not from the user cache.
		$wpdb->prepare(
			"SELECT meta_value FROM {$wpdb->usermeta} WHERE user_id = %d AND meta_key = %s LIMIT 1",
			(int) $user_id,
			$meta_key
		)
	);
	if ( ! is_string( $value ) ) {
		return array();
	}
	$caps = maybe_unserialize( $value );
	return is_array( $caps ) ? $caps : array();
}

/**
 * Whether this user may keep Administrator for the site of a capabilities key.
 *
 * A missing allowlist still trusts the database, until the first snapshot is written.
 *
 * @param int    $user_id  User ID.
 * @param string $meta_key Capabilities meta key.
 * @return bool
 */
function arl_id_is_allowed_administrator( $user_id, $meta_key ) {
	$allowed = arl_allowed_ids_for_blog( arl_blog_id_from_capabilities_key( $meta_key ) );
	if ( null === $allowed ) {
		return true;
	}
	return in_array( (int) $user_id, $allowed, true );
}

/**
 * Blog ID encoded in a capabilities meta key.
 *
 * @param string $meta_key Capabilities meta key.
 * @return int
 */
function arl_blog_id_from_capabilities_key( $meta_key ) {
	global $wpdb;

	$base = preg_quote( $wpdb->base_prefix, '/' );
	if ( is_string( $meta_key ) && preg_match( '/^' . $base . '(\d+)_capabilities$/', $meta_key, $matches ) ) {
		return (int) $matches[1];
	}
	return (int) get_current_blog_id();
}

/**
 * Allowed administrator IDs for one site, or null when that site has no snapshot yet.
 *
 * @param int $blog_id Site ID.
 * @return int[]|null
 */
function arl_allowed_ids_for_blog( $blog_id ) {
	$map = arl_allowlist_map();
	if ( ! is_array( $map ) || ! array_key_exists( (int) $blog_id, $map ) ) {
		return null;
	}
	return arl_normalize_id_list( $map[ (int) $blog_id ] );
}

/**
 * Replace the allowed administrator IDs for one site.
 *
 * @param int   $blog_id Site ID.
 * @param int[] $ids     User IDs.
 */
function arl_set_allowed_ids_for_blog( $blog_id, array $ids ) {
	$map = arl_allowlist_map();
	if ( ! is_array( $map ) ) {
		$map = array();
	}
	$map[ (int) $blog_id ] = arl_normalize_id_list( $ids );
	arl_write_allowlist_map( $map );
}

/**
 * Full allowlist map, cached for the request.
 *
 * @param array|null $replace Replacement map, or null to read.
 * @return array|null
 */
function arl_allowlist_map( $replace = null ) {
	static $loaded = false;
	static $map    = null;

	if ( is_array( $replace ) ) {
		$map    = $replace;
		$loaded = true;
		return $map;
	}
	if ( $loaded ) {
		return $map;
	}

	$loaded = true;
	$filesystem = arl_filesystem();
	$path       = arl_allowlist_path();
	if ( '' !== $path && $filesystem && $filesystem->exists( $path ) ) {
		$raw  = $filesystem->get_contents( $path );
		$data = is_string( $raw ) ? json_decode( $raw, true ) : null;
		if ( is_array( $data ) ) {
			$map = arl_normalize_allowlist_map( $data );
			return $map;
		}
	}

	$option = get_option( 'jm_admin_role_lock_administrators', null );
	$map    = is_array( $option ) ? $option : null;
	return $map;
}

/**
 * Persist the allowlist as JSON under uploads.
 *
 * @param array $map Site ID to user ID list.
 */
function arl_write_allowlist_map( array $map ) {
	$clean = arl_normalize_allowlist_map( $map );
	if ( ! is_array( $clean ) ) {
		$clean = array();
	}
	arl_allowlist_map( $clean );
	update_option( 'jm_admin_role_lock_administrators', $clean, false );

	$dir = arl_allowlist_dir();
	if ( '' === $dir || ! wp_mkdir_p( $dir ) ) {
		return;
	}

	$body = wp_json_encode( $clean );
	if ( ! is_string( $body ) ) {
		return;
	}

	$filesystem = arl_filesystem();
	$path       = arl_allowlist_path();
	if ( ! $filesystem || '' === $path ) {
		return;
	}

	$filesystem->put_contents( $path, $body, FS_CHMOD_FILE );
}

/**
 * Direct filesystem access for the allowlist JSON.
 *
 * @return WP_Filesystem_Base|null
 */
function arl_filesystem() {
	global $wp_filesystem;

	if ( $wp_filesystem instanceof WP_Filesystem_Base ) {
		return $wp_filesystem;
	}

	if ( ! function_exists( 'WP_Filesystem' ) ) {
		require_once ABSPATH . 'wp-admin/includes/file.php';
	}

	if ( ! WP_Filesystem() || ! $wp_filesystem instanceof WP_Filesystem_Base ) {
		return null;
	}

	return $wp_filesystem;
}

/**
 * Directory of the allowlist JSON.
 *
 * @return string
 */
function arl_allowlist_dir() {
	$uploads = wp_upload_dir();
	if ( ! empty( $uploads['error'] ) || empty( $uploads['basedir'] ) ) {
		return '';
	}
	return trailingslashit( $uploads['basedir'] ) . 'jm-admin-role-lock';
}

/**
 * Path of the allowlist JSON.
 *
 * @return string
 */
function arl_allowlist_path() {
	$dir = arl_allowlist_dir();
	if ( '' === $dir ) {
		return '';
	}
	return $dir . '/administrators.json';
}

/**
 * Site IDs as keys and administrator user IDs as values.
 *
 * @param mixed $data Decoded JSON or stored map.
 * @return array|null
 */
function arl_normalize_allowlist_map( $data ) {
	if ( ! is_array( $data ) ) {
		return null;
	}
	$clean = array();
	foreach ( $data as $blog_id => $ids ) {
		$clean[ (int) $blog_id ] = arl_normalize_id_list( $ids );
	}
	ksort( $clean, SORT_NUMERIC );
	return $clean;
}

/**
 * Unique positive user IDs in ascending order.
 *
 * @param mixed $ids Candidate IDs.
 * @return int[]
 */
function arl_normalize_id_list( $ids ) {
	if ( ! is_array( $ids ) ) {
		return array();
	}
	$out = array();
	foreach ( $ids as $id ) {
		$id = (int) $id;
		if ( $id > 0 ) {
			$out[ $id ] = $id;
		}
	}
	$out = array_values( $out );
	sort( $out, SORT_NUMERIC );
	return $out;
}

if ( did_action( 'plugins_loaded' ) ) {
	arl_reconcile_database_administrators();
}
