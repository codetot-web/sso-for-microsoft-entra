# Hooks

Filters and actions provided by SSO for Microsoft Entra. Add them in a custom plugin or a must-use plugin.

## Filters

### `sfme_oidc_scopes`

Scopes requested from Microsoft. Default: `openid`, `profile`, `email`.

```php
add_filter( 'sfme_oidc_scopes', fn( array $scopes ) => array_merge( $scopes, array( 'offline_access' ) ) );
```

### `sfme_token_claims`

Validated ID token claims, before they are used to find or create the user.

| Parameter | Type | Description |
|---|---|---|
| `$payload` | array | Claims from the verified ID token. |

### `sfme_allow_email_linking`

Whether an existing WordPress user may be matched to an Entra identity by email when no object ID is linked yet. Default `true`. Return `false` to accept object ID matches only.

| Parameter | Type | Description |
|---|---|---|
| `$allowed` | bool | Whether linking is allowed. |
| `$claims` | array | ID token claims. |

```php
add_filter( 'sfme_allow_email_linking', '__return_false' );
```

### `sfme_allow_privileged_email_linking`

Whether an account that can manage the site or its users may be matched by email. The default is the **Link Administrators by Email** setting, which is off. An account that is already linked to an object ID is not affected.

| Parameter | Type | Description |
|---|---|---|
| `$allowed` | bool | Value of the setting. |
| `$user_id` | int | User matched by email. |
| `$claims` | array | ID token claims. |

### `sfme_login_redirect`

Where the user is sent after a successful SSO login. The returned URL must be on the same site; anything else falls back to wp-admin.

| Parameter | Type | Description |
|---|---|---|
| `$redirect_to` | string | Destination: the page requested before login, or wp-admin. |
| `$user_id` | int | User who logged in. |
| `$stored` | string | Destination requested before login, or an empty string. |

```php
add_filter(
	'sfme_login_redirect',
	fn( $url, $user_id, $stored ) => ( '' === $stored && ! user_can( $user_id, 'edit_posts' ) ) ? home_url( '/' ) : $url,
	10,
	3
);
```

### `sfme_client_ip`

Client IP address used for rate limiting and the error log. Default: `REMOTE_ADDR`. Use it when the site is behind a trusted reverse proxy or CDN, and only read a header that your own proxy sets.

```php
add_filter( 'sfme_client_ip', fn( $ip ) => $_SERVER['HTTP_CF_CONNECTING_IP'] ?? $ip );
```

### `sfme_rate_limit_attempts`

Failed SSO callbacks allowed per client within a window. Default: the Max Attempts setting (5).

### `sfme_rate_limit_window`

Length of the rate-limit window in seconds. Default: the Window setting (900). Minimum 60.

### `sfme_rate_limit_initiations`

Logins one client may start within a window. Default: six times the failure limit, at least 30.

### `sfme_oauth_session_cookie_params`

Parameters passed to `setcookie()` for the `sfme_oauth_session` cookie that binds the OAuth state to the browser.

| Parameter | Type | Description |
|---|---|---|
| `$params` | array | `expires`, `path`, `domain`, `secure`, `httponly`, `samesite`. |

## Actions

### `sfme_user_authenticated`

Fires after the WordPress session is created and before the redirect.

| Parameter | Type | Description |
|---|---|---|
| `$user_id` | int | User who logged in. |
| `$claims` | array | ID token claims. |
| `$protocol` | string | Always `oidc`. |

```php
add_action(
	'sfme_user_authenticated',
	function ( $user_id, $claims ) {
		if ( in_array( 'GROUP-OBJECT-ID', $claims['groups'] ?? array(), true ) ) {
			( new WP_User( $user_id ) )->set_role( 'editor' );
		}
	},
	10,
	2
);
```

### `sfme_user_linked_by_email`

Fires when an existing WordPress user is matched to an Entra identity by email.

| Parameter | Type | Description |
|---|---|---|
| `$user_id` | int | Matched user. |
| `$claims` | array | ID token claims. |

### `sfme_email_link_refused`

Fires when a user was matched by email but not linked, because the account already belongs to another Entra identity or can manage the site while **Link Administrators by Email** is off. The login fails with `sfme_link_conflict` or `sfme_link_privileged`.

| Parameter | Type | Description |
|---|---|---|
| `$user_id` | int | Matched user. |
| `$claims` | array | ID token claims. |

## Core hooks

- The plugin fires the core `wp_login` action after an SSO login, with the user login and `WP_User` object.
- It filters `logout_url` when Single Logout is on, pointing users who signed in with SSO to `/sso/logout`.

## Error codes

Codes written to the error log and passed to `wp-login.php?sso_error=`. IdP errors are prefixed with `idp_error_`.

| Code | Meaning |
|---|---|
| `sso_build_url_failed` | The discovery document could not be fetched or parsed. |
| `invalid_request_method` | The callback was not a GET request. |
| `missing_callback_params` | `code` or `state` is missing. |
| `idp_error_<code>` | Microsoft returned an error to the callback, for example `idp_error_access_denied`. |
| `rate_limited` | Too many failed callbacks from this address. |
| `login_rate_limited` | Too many logins started from this address. |
| `oidc_callback_failed` | State, token exchange or ID token validation failed. |
| `user_provision_failed` | No user could be found or created. |
| `user_not_found` | The resolved user no longer exists. |
