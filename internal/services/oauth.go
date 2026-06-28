package services

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sync"
	"time"

	"auth-system/internal/models"
	"auth-system/internal/utils"
)

// ── State Store (in-memory; use Redis in production) ──────────────────────────

type oauthStateEntry struct {
	CreatedAt time.Time
}

var (
	stateStore   = make(map[string]*oauthStateEntry)
	stateStoreMu sync.RWMutex
	stateTTL     = 10 * time.Minute
)

func GenerateOAuthState() string {
	state := utils.GenerateSecureToken(16)
	stateStoreMu.Lock()
	stateStore[state] = &oauthStateEntry{CreatedAt: time.Now()}
	stateStoreMu.Unlock()
	return state
}

func ValidateOAuthState(state string) bool {
	stateStoreMu.Lock()
	defer stateStoreMu.Unlock()

	entry, exists := stateStore[state]
	if !exists {
		return false
	}
	delete(stateStore, state)

	return time.Since(entry.CreatedAt) < stateTTL
}

// ── Google OAuth ──────────────────────────────────────────────────────────────

const (
	googleAuthURL     = "https://accounts.google.com/o/oauth2/v2/auth"
	googleTokenURL    = "https://oauth2.googleapis.com/token"
	googleUserInfoURL = "https://www.googleapis.com/oauth2/v3/userinfo"
)

func GetGoogleAuthURL(state, clientID, callbackURL string) string {
	params := url.Values{
		"client_id":     {clientID},
		"redirect_uri":  {callbackURL},
		"response_type": {"code"},
		"scope":         {"openid email profile"},
		"state":         {state},
		"access_type":   {"offline"},
		"prompt":        {"select_account"},
	}
	return googleAuthURL + "?" + params.Encode()
}

func ExchangeGoogleCode(code, clientID, clientSecret, callbackURL string) (*models.OAuthProfile, error) {
	tokenResp, err := httpPostForm(googleTokenURL, url.Values{
		"code":          {code},
		"client_id":     {clientID},
		"client_secret": {clientSecret},
		"redirect_uri":  {callbackURL},
		"grant_type":    {"authorization_code"},
	})
	if err != nil {
		return nil, utils.OAuthError("Failed to exchange Google code: " + err.Error())
	}

	tokenData := make(map[string]any)
	if err := json.Unmarshal(tokenResp, &tokenData); err != nil {
		return nil, utils.OAuthError("Failed to parse Google token response")
	}

	accessToken, ok := tokenData["access_token"].(string)
	if !ok {
		return nil, utils.OAuthError("Failed to get access token from Google")
	}

	userResp, err := httpGet(googleUserInfoURL, map[string]string{
		"Authorization": "Bearer " + accessToken,
	})
	if err != nil {
		return nil, utils.OAuthError("Failed to fetch Google user info")
	}

	googleUser := make(map[string]any)
	if err := json.Unmarshal(userResp, &googleUser); err != nil {
		return nil, utils.OAuthError("Failed to parse Google user info")
	}

	email, _ := googleUser["email"].(string)
	if email == "" {
		return nil, utils.OAuthError("Google account has no email")
	}

	sub, _ := googleUser["sub"].(string)
	name, _ := googleUser["name"].(string)
	if name == "" {
		name = email[:findAtIndex(email, '@')]
	}
	picture, _ := googleUser["picture"].(string)

	var expiresAt *time.Time
	if exp, ok := tokenData["expires_in"].(float64); ok {
		t := time.Now().Add(time.Duration(exp) * time.Second)
		expiresAt = &t
	}

	refreshToken, _ := tokenData["refresh_token"].(string)

	return &models.OAuthProfile{
		Provider:          models.OAuthGoogle,
		ProviderAccountID: sub,
		Email:             email,
		Name:              name,
		AvatarURL:         picture,
		AccessToken:       accessToken,
		RefreshToken:      refreshToken,
		ExpiresAt:         expiresAt,
	}, nil
}

// ── GitHub OAuth ──────────────────────────────────────────────────────────────

const (
	gitHubAuthURL   = "https://github.com/login/oauth/authorize"
	gitHubTokenURL  = "https://github.com/login/oauth/access_token"
	gitHubUserURL   = "https://api.github.com/user"
	gitHubEmailsURL = "https://api.github.com/user/emails"
)

func GetGitHubAuthURL(state, clientID, callbackURL string) string {
	params := url.Values{
		"client_id":    {clientID},
		"redirect_uri": {callbackURL},
		"scope":        {"read:user user:email"},
		"state":        {state},
	}
	return gitHubAuthURL + "?" + params.Encode()
}

func ExchangeGitHubCode(code, clientID, clientSecret string) (*models.OAuthProfile, error) {
	tokenResp, err := httpPostFormWithAccept(gitHubTokenURL,
		url.Values{
			"code":          {code},
			"client_id":     {clientID},
			"client_secret": {clientSecret},
		},
		"application/json",
	)
	if err != nil {
		return nil, utils.OAuthError("Failed to exchange GitHub code: " + err.Error())
	}

	tokenData := make(map[string]any)
	if err := json.Unmarshal(tokenResp, &tokenData); err != nil {
		return nil, utils.OAuthError("Failed to parse GitHub token response")
	}

	if errMsg, ok := tokenData["error"].(string); ok && errMsg != "" {
		errDesc, _ := tokenData["error_description"].(string)
		return nil, utils.OAuthError(fmt.Sprintf("GitHub OAuth error: %s", errDesc))
	}

	accessToken, ok := tokenData["access_token"].(string)
	if !ok {
		return nil, utils.OAuthError("Failed to get access token from GitHub")
	}

	// Fetch user profile and emails concurrently
	type fetchResult struct {
		data []byte
		err  error
	}

	userCh := make(chan fetchResult, 1)
	emailsCh := make(chan fetchResult, 1)

	go func() {
		data, err := httpGet(gitHubUserURL, map[string]string{
			"Authorization": "Bearer " + accessToken,
			"Accept":        "application/vnd.github+json",
		})
		userCh <- fetchResult{data, err}
	}()

	go func() {
		data, err := httpGet(gitHubEmailsURL, map[string]string{
			"Authorization": "Bearer " + accessToken,
			"Accept":        "application/vnd.github+json",
		})
		emailsCh <- fetchResult{data, err}
	}()

	uResult := <-userCh
	if uResult.err != nil {
		return nil, utils.OAuthError("Failed to fetch GitHub user info")
	}

	githubUser := make(map[string]any)
	if err := json.Unmarshal(uResult.data, &githubUser); err != nil {
		return nil, utils.OAuthError("Failed to parse GitHub user info")
	}

	// Get email
	email, _ := githubUser["email"].(string)

	if email == "" {
		eResult := <-emailsCh
		if eResult.err == nil {
			var emails []struct {
				Email    string `json:"email"`
				Primary  bool   `json:"primary"`
				Verified bool   `json:"verified"`
			}
			if err := json.Unmarshal(eResult.data, &emails); err == nil {
				for _, e := range emails {
					if e.Primary && e.Verified {
						email = e.Email
						break
					}
				}
				if email == "" && len(emails) > 0 {
					email = emails[0].Email
				}
			}
		}
	}

	if email == "" {
		return nil, utils.OAuthError("No verified email found on GitHub account. Please add a public email.")
	}

	id := fmt.Sprintf("%v", githubUser["id"])
	name, _ := githubUser["name"].(string)
	if name == "" {
		login, _ := githubUser["login"].(string)
		name = login
	}
	if name == "" {
		name = email[:findAtIndex(email, '@')]
	}
	avatarURL, _ := githubUser["avatar_url"].(string)

	return &models.OAuthProfile{
		Provider:          models.OAuthGitHub,
		ProviderAccountID: id,
		Email:             email,
		Name:              name,
		AvatarURL:         avatarURL,
		AccessToken:       accessToken,
	}, nil
}

// ── Helpers ───────────────────────────────────────────────────────────────────

func findAtIndex(s string, char byte) int {
	for i := 0; i < len(s); i++ {
		if s[i] == char {
			return i
		}
	}
	return len(s)
}

func httpPostForm(urlStr string, data url.Values) ([]byte, error) {
	return httpPostFormWithAccept(urlStr, data, "application/json")
}

func httpPostFormWithAccept(urlStr string, data url.Values, accept string) ([]byte, error) {
	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.PostForm(urlStr, data)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	return io.ReadAll(resp.Body)
}

func httpGet(urlStr string, headers map[string]string) ([]byte, error) {
	client := &http.Client{Timeout: 10 * time.Second}
	req, err := http.NewRequest("GET", urlStr, nil)
	if err != nil {
		return nil, err
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	return io.ReadAll(resp.Body)
}
