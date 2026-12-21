# XAuthConnect Provider for The PHP League OAuth 2.0 Client

[![Latest Stable Version](https://img.shields.io/packagist/v/xauth/oauth2-xauthconnect.svg?label=Packagist&logo=packagist)](https://packagist.org/packages/xauth/oauth2-xauthconnect)
[![Total Downloads](https://img.shields.io/packagist/dt/xauth/oauth2-xauthconnect.svg?label=Downloads&logo=packagist)](https://packagist.org/packages/xauth/oauth2-xauthconnect)
[![License](https://img.shields.io/packagist/l/xauth/oauth2-xauthconnect.svg?label=Licence&logo=open-source-initiative)](https://packagist.org/packages/xauth/oauth2-xauthconnect)
[![Tests](https://img.shields.io/github/actions/workflow/status/xauth-ecosystem/oauth2-xauthconnect/phpunit.yml?label=Tests&logo=github)](https://github.com/xauth-ecosystem/oauth2-xauthconnect/actions/workflows/phpunit.yml)
[![Test Coverage](https://img.shields.io/codecov/c/github/xauth-ecosystem/oauth2-xauthconnect?label=Test%20Coverage&logo=codecov)](https://app.codecov.io/gh/xauth-ecosystem/oauth2-xauthconnect)
[![Static Analysis](https://img.shields.io/github/actions/workflow/status/xauth-ecosystem/oauth2-xauthconnect/phpstan.yml?label=PHPStan&logo=github)](https://github.com/xauth-ecosystem/oauth2-xauthconnect/actions/workflows/phpstan.yml)

This package provides an OAuth 2.0 / OpenID Connect client provider for integrating with [`xauthd`](https://github.com/xauth-ecosystem/xauthd) (formerly XAuthConnect). It is built to work with the popular [`league/oauth2-client`](https://github.com/thephpleague/oauth2-client) package.

This provider allows you to easily implement the "Login with XAuthConnect" functionality in any PHP application that uses `league/oauth2-client`.

## Features

- **OIDC Discovery:** Automatically configure endpoints from a single `issuer` URL.
- Implements the standard **Authorization Code Grant** flow.
- Supports **PKCE** (Proof Key for Code Exchange) and automatic **OIDC `nonce`** generation for `openid` requests.
- Validates `id_token` signatures (RS256 via JWKS), `iss`, `aud`, and `nonce` claims automatically.
- Uses standard OIDC default scopes (`openid`, `profile`) and supports dynamic custom scopes (e.g. `economy:balance`).
- Provides helper methods for token management:
  - **Token Introspection** (`introspectToken`)
  - **Token Revocation** (`revokeToken`)
- Fully compliant with the `league/oauth2-client` `AbstractProvider`.
- Exposes user data (`getId()`, `getNickname()`, `getScope()`) through a `ResourceOwner` object.

## Installation

Install the package via Composer:

```bash
composer require xauth/oauth2-xauthconnect
```

This package now requires `guzzlehttp/guzzle` v8.2 or greater.

### Installing from a local path (for development)

If you're developing this library locally or need to use it as a path repository:

1. Place this library in a directory within your project (e.g., `oauth_libs/oauth2-xauthconnect`).
2. Add the following to your main `composer.json` file:

```json
{
    "require": {
        "xauth/oauth2-xauthconnect": "@dev"
    },
    "repositories": [
        {
            "type": "path",
            "url": "./path/to/your/oauth2-xauthconnect"
        }
    ],
    "minimum-stability": "dev"
}
```

3. Run `composer update` to install the dependencies.

## Usage

Follow these steps to integrate XAuthConnect into your application.

### 1. Initialization

You can initialize the provider in two ways.

#### Method 1: OIDC Discovery (Recommended)

Provide the `issuer` URL of your XAuthConnect server. The provider will automatically discover all the required endpoint URLs.

> [!IMPORTANT]
> The `issuer` URL must be publicly accessible and resolvable from the environment where your application is running for OIDC discovery to succeed. If the issuer is not accessible, you must use Method 2 for manual configuration.

```php
require_once 'vendor/autoload.php';

$provider = new ChernegaSergiy\XAuthConnect\OAuth2\Client\Provider\XAuthConnect([
    'clientId'     => 'your-client-id',
    'clientSecret' => 'your-client-secret',
    'redirectUri'  => 'https://your-redirect-uri.com',
    'issuer'       => 'https://auth.example.com' // Public web.issuer_url of your xauthd server
]);
```

#### Method 2: Manual Configuration

If your OIDC `issuer` is not publicly accessible, or if you need to specify or override specific endpoint URLs manually, you can do so by providing them in the constructor options. This method is also useful for overriding a specific endpoint URL discovered via the `issuer`.

The following options are available for manual configuration:

- `baseAuthorizationUrl`
- `baseAccessTokenUrl`
- `resourceOwnerDetailsUrl`
- `introspectUrl`
- `revokeUrl`
- `jwksUrl`

For example, if the discovery document provides a wrong `token_endpoint`, you can override it:

```php
$provider = new ChernegaSergiy\XAuthConnect\OAuth2\Client\Provider\XAuthConnect([
    'clientId'                => 'your-client-id',
    'clientSecret'            => 'your-client-secret',
    'redirectUri'             => 'https://your-redirect-uri.com',
    'issuer'                  => 'https://auth.example.com', // Still recommended

    // Manually override the token endpoint
    'baseAccessTokenUrl'      => 'https://new-token-url.com/token',
]);
```

### 2. Authorization

Redirect the user to the XAuthConnect server to authorize your application.

```php
// If we don't have an authorization code then get one
if (!isset($_GET['code'])) {

    // Fetch the authorization URL from the provider; this generates state,
    // PKCE code verifier, and an OIDC nonce (when requesting the 'openid' scope).
    $authorizationUrl = $provider->getAuthorizationUrl([
        'scope' => ['openid', 'profile', 'economy:balance'],
    ]);
    $_SESSION['oauth2state'] = $provider->getState();
    $_SESSION['oauth2pkceCode'] = $provider->getPkceCode();
    $_SESSION['oauth2nonce'] = $provider->getNonce();

    header('Location: ' . $authorizationUrl);
    exit;

// Check given state against previously stored one to mitigate CSRF attack
} elseif (empty($_GET['state']) || (isset($_SESSION['oauth2state']) && $_GET['state'] !== $_SESSION['oauth2state'])) {

    if (isset($_SESSION['oauth2state'])) {
        unset($_SESSION['oauth2state']);
    }

    exit('Invalid state');
}
```

### 3. Getting an Access Token

After the user authorizes, they will be redirected back to your `redirectUri` with a `code`. Use this code to get an access token.

```php
try {
    // Restore the PKCE code verifier generated before redirecting.
    if (isset($_SESSION['oauth2pkceCode'])) {
        $provider->setPkceCode($_SESSION['oauth2pkceCode']);
        unset($_SESSION['oauth2pkceCode']);
    }

    // Exchanges the code for tokens and validates the ID token (JWKS, iss, aud, nonce).
    $accessToken = $provider->getAccessToken('authorization_code', [
        'code' => $_GET['code']
    ]);

    // We have an access token, let's use it!
    echo 'Access Token: ' . $accessToken->getToken() . "<br>";
    echo 'Refresh Token: ' . $accessToken->getRefreshToken() . "<br>";
    echo 'Expired in: ' . $accessToken->getExpires() . "<br>";
    echo 'Already expired? ' . ($accessToken->hasExpired() ? 'Yes' : 'No') . "<br>";

} catch (\League\OAuth2\Client\Provider\Exception\IdentityProviderException $e) {
    // Failed to get the access token or user details.
    exit($e->getMessage());
}
```

### 4. Getting Resource Owner Details

With the access token, you can now fetch the user's profile information.

```php
try {
    // Returns a XAuthConnectUser instance.
    $user = $provider->getResourceOwner($accessToken);

    printf('Hello, %s!', $user->getNickname());
    echo 'Your user ID is: ' . $user->getId();
    echo 'Balance: ' . $user->getScope('economy:balance');

    // Get all user data as an array.
    var_dump($user->toArray());

} catch (Exception $e) {
    // Failed to get user details
    exit('Oh dear...');
}
```

## Extra Features

This provider includes methods for XAuthConnect-specific endpoints.

### Introspecting a Token

You can check if a token is active and view its metadata.

```php
$introspectionResult = $provider->introspectToken($accessToken->getToken());

if ($introspectionResult['active']) {
    echo "Token is active.\n";
    echo "Expires at: " . date('Y-m-d H:i:s', $introspectionResult['exp']);
} else {
    echo "Token is not active.";
}
```

### Revoking a Token

You can invalidate an access or refresh token on the server.

```php
// Revoke the access token
$provider->revokeToken($accessToken->getToken());

// Revoke the refresh token
$provider->revokeToken($accessToken->getRefreshToken());

echo "Tokens have been revoked.";
```

## Contributing

Contributions are welcome and appreciated! Here's how you can contribute:

1. Fork the project on GitHub.
2. Create your feature branch (`git checkout -b feature/AmazingFeature`).
3. Commit your changes (`git commit -m 'Add some AmazingFeature'`).
4. Push to the branch (`git push origin feature/AmazingFeature`).
5. Open a Pull Request.

Please make sure to update tests as appropriate and adhere to the existing coding style.

## License

This library is licensed under the CSSM Unlimited License v2.0 (CSSM-ULv2). See the [LICENSE](LICENSE) file for details.
