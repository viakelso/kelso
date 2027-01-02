package managed

import "slices"

// SignInWay is one way in which a person can sign in at a service, in English words for people.
type SignInWay struct {
	ID            string // the connector's authorization variant, which never changes its meaning
	Description   string
	Bot           bool     // it connects the OAuth app's bot, of which a service's own workspace has one, and not the person
	AsksFor       []string // what the service asks the person to allow, or what a typed secret lets kelso do there
	Writes        bool     // that includes writing; otherwise the connection is made to read only, whatever the service grants
	Form          *SignInForm
	Before        []string // what the person has to know before they sign in, beyond AsksFor
	AdminApproves bool     // in a company the service can refuse everybody until an administrator approved the app
}

// SignInForm is for a way in which the person types a secret on kelso's own page instead of signing in at the service. Their
// browser seals it for the pool's broker, so nothing here or in the gateway ever holds one.
type SignInForm struct {
	Fields []SignInField // what has to be known before the secret, because it decides where that goes; never a secret
	Secret SignInField   // without a Label where the page has words of its own for it
	Link   string        // the service's page where such a secret is made; {host} is the field's value
	Rights string        // what the account may do with every such secret; empty where the service says it of each one
}

// SignInField is one thing that the person types. Key is the connector's config field.
type SignInField struct{ Key, Label, Default, Hint string }

// Sealed reports a way in which the person types a secret.
func (w SignInWay) Sealed() bool { return w.Form != nil }

// Method is the way's method as the pool reports it.
func (w SignInWay) Method() string {
	if w.Sealed() {
		return MethodSealed
	}
	return MethodOAuth
}

// The methods of a way to sign in.
const (
	MethodOAuth  = "oauth2"
	MethodSealed = "sealed"
)

const (
	gitHubRepos  = "Read and change all your repositories, private ones included, with their code, settings, webhooks and who has access"
	gitHubOrgs   = "Manage your own projects, and the projects, invitations, team memberships and webhooks of your organisations"
	googleWho    = "See your email address and the personal info that you made public"
	googleMail   = "Read, write, send and delete your mail, and see your mail settings"
	googleEvents = "See and change the events in all your calendars, and see the list of your calendars"
	googleFiles  = "See, change, create and delete all your files in Google Drive"
	slackPeople  = "See the channels of your Slack workspace and the people in it"
	slackRead    = "Read all public channels, and the private channels and direct messages that you are in, with their files and reactions"
	slackSearch  = "Search everything that you can see in Slack"
	slackSend    = "Send, change and delete messages, files and reactions in your name, and start direct messages"
	allItsRights = "Use all the rights that the token was made with, which kelso can't make smaller at "
)

// connectWays are the sign-ins of each connector. The first is the one that runs when nobody chose: the broker then takes
// the manifest's first. The words say what the services' documentation says of the scopes that the manifest asks for, and more
// where that isn't clear, never less. Only a way with words can be chosen, because nobody could tell the person what they agree to.
var connectWays = map[string][]SignInWay{
	"github": {{ID: "oauth_app", Description: "Full access to repositories", AsksFor: []string{gitHubRepos, gitHubOrgs}, Writes: true}},
	"gitlab": {
		{ID: "oauth_app", Description: "To read and write",
			AsksFor: []string{"Read and change everything that your GitLab account can, in all your groups and projects, with code and packages"}, Writes: true},
		{ID: "oauth_app_read", Description: "Only to read",
			AsksFor: []string{"Read everything that your GitLab account can, in all your groups and projects, with code and packages"}},
		{ID: "token", Description: "With an access token, also on your own GitLab server", AsksFor: []string{
			"With api ticked when you make it: read and change everything that the token's account can, in all its groups and projects, with code and packages",
			"With only read_api ticked: only read that", allItsRights + "GitLab, so make one with no more than is needed"}, Writes: true,
			Form: &SignInForm{Fields: []SignInField{{Key: "host", Label: "Your GitLab server", Default: "gitlab.com", Hint: "gitlab.com, or the address of your own server, such as gitlab.example.com"}},
				Secret: SignInField{Label: "Access token", Hint: "In GitLab, open your profile's settings and then Access tokens, and add one. Tick api there, or read_api if it should only read. The token of a project or a group works too."},
				Link:   "https://{host}/-/user_settings/personal_access_tokens"}},
	},
	"google": {
		{ID: "oauth_app", Description: "Mail, calendar and files", AsksFor: []string{googleMail, googleEvents, googleFiles, googleWho}, Writes: true},
		{ID: "oauth_calendar_send", Description: "Calendar, and sending mail without reading it",
			AsksFor: []string{"Send mail in your name", googleEvents, googleWho}, Writes: true},
		{ID: "oauth_mail_files", Description: "Mail and files, without the calendar", AsksFor: []string{googleMail, googleFiles, googleWho}, Writes: true},
	},
	"linear": {
		{ID: "oauth_app", Description: "To read and write", AsksFor: []string{"Read and change everything that your Linear account can, such as issues, comments and projects"}, Writes: true},
		{ID: "oauth_app_read", Description: "Only to read", AsksFor: []string{"Read everything that your Linear account can, such as issues, comments and projects"}},
	},
	mailConnector: {{ID: "password", Description: "With the password of your mailbox, or an app password", AsksFor: []string{
		"Read, change, move and delete all the mail in your mailbox", "Send mail in your name, unless you leave out the server for sending",
		"A password has all the rights of your mailbox, which kelso can't make smaller at your provider. An app password can be taken back there without changing your own"}, Writes: true,
		// The first is all that the page asks for where the pool knows the provider.
		Form: &SignInForm{Fields: []SignInField{
			{Key: "login", Label: "Your mail address", Hint: "kelso looks only at the part after the @, to find your provider's servers."},
			{Key: "imap_host", Label: "Server for reading (IMAP)", Hint: "Its name, such as imap.example.com"},
			{Key: "imap_port", Label: "Port for reading", Hint: "Leave it empty for the usual one: 993, or 143 with STARTTLS"},
			{Key: "imap_tls", Label: "Encryption for reading"},
			{Key: "smtp_host", Label: "Server for sending (SMTP)", Hint: "Its name, such as smtp.example.com. Leave it empty to connect the mailbox without sending."},
			{Key: "smtp_port", Label: "Port for sending", Hint: "Leave it empty for the usual one: 465, or 587 with STARTTLS"},
			{Key: "smtp_tls", Label: "Encryption for sending"},
			{Key: "from", Label: "Address to send from", Hint: "Leave it empty if your login is that address."}},
			Secret: SignInField{Label: "Password or app password"}, Rights: "Everything that your password allows in this mailbox"}}},
	"mattermost": {{ID: "token", Description: "With an access token", AsksFor: []string{
		"Read and change everything that the token's account can in Mattermost, such as messages, files and channels, private ones included",
		allItsRights + "Mattermost, so use an account that isn't an administrator"}, Writes: true,
		Form: &SignInForm{Fields: []SignInField{{Key: "host", Label: "Your Mattermost server", Hint: "Its address, such as chat.example.com"}},
			Secret: SignInField{Label: "Access token", Hint: "In Mattermost, open your profile, then Security and Personal Access Tokens, and create one. If that isn't there, your server's administrator has to allow it. The token of a bot account works too."},
			Rights: "Everything that this account can do in Mattermost"}}},
	// Microsoft's terms ask for the person's express and specific permission for what an app does with their mail.
	"microsoft": {{ID: "oauth_read", Description: "Only to read mail", AdminApproves: true,
		AsksFor: []string{"Read all your mail", "See your name, your email address and your profile", "Keep this access until you or your administrator end it"},
		Before:  []string{"AI agents will read the mail of this account, through kelso.", "In a company or school, an administrator may have to approve this app at Microsoft first."}}},
	// Notion is asked for no scopes: what its app may do is set at Notion, so this is the most that it can be.
	"notion": {{ID: "oauth_app", Description: "The pages you choose", AsksFor: []string{
		"Read, change and create content in the Notion pages and databases that you choose, and in all pages below them",
		"Read and write comments there", "See the people in your Notion workspace, with their email addresses"}, Writes: true}},
	"slack": {
		{ID: "oauth_app", Description: "As the app's bot, in the channels it is added to", Bot: true, AsksFor: []string{
			"Read the channels that the bot is in, with their files and reactions", "Send, change and delete messages, files and reactions as the bot", slackPeople}, Writes: true},
		{ID: "oauth_user_read", Description: "As yourself, only to read", AsksFor: []string{slackRead, slackSearch, slackPeople}},
		{ID: "oauth_user", Description: "As yourself, to read and write", AsksFor: []string{slackRead, slackSearch, slackSend, slackPeople}, Writes: true},
		{ID: "oauth_user_no_search", Description: "As yourself, to read and write, without search", AsksFor: []string{slackRead, slackSend, slackPeople}, Writes: true},
	},
	"telegram": {{ID: "bot_token", Description: "With your bot's token", Bot: true, AsksFor: []string{
		"Read the messages that the bot gets, with their files, and see the chats it is in", "Send, change and delete messages as the bot, and do all else that the bot can in its chats",
		allItsRights + "Telegram"}, Writes: true,
		Form: &SignInForm{Secret: SignInField{Label: "The bot's token", Hint: "In Telegram, open BotFather, send /mybots, and choose your bot and then API Token. Paste only the token, not the whole message. It looks like 1234567890:AAbbCC…"},
			Link: "https://t.me/BotFather", Rights: "Everything that this bot can do in Telegram"}}},
}

// ConnectWay finds a way to sign in at a connector, its default with an empty id.
func ConnectWay(connector, id string) (SignInWay, bool) {
	ways := connectWays[connector]
	i := slices.IndexFunc(ways, func(w SignInWay) bool { return id == "" || w.ID == id })
	if i < 0 {
		return SignInWay{}, false
	}
	return ways[i], true
}

// OAuthWays are the ways to sign in at a connector's service with an OAuth app, its default first. Sealed ways aren't among
// them: only a product's connect page has those.
func OAuthWays(connector string) []SignInWay {
	return slices.DeleteFunc(slices.Clone(connectWays[connector]), SignInWay.Sealed)
}

// offeredWays are the ways in which an account can be connected at a connector now. first says that its default is among them.
func offeredWays(offers []SignInOffer, connector string) (ways []SignInWay, first bool) {
	for i, w := range connectWays[connector] {
		if connectOffer(offers, connector, w.ID) != nil {
			ways, first = append(ways, w), first || i == 0
		}
	}
	return ways, first
}

// oauthServer is the server whose OAuth apps a connector's sign-ins use, where its service has several servers.
func oauthServer(connector string) string {
	for _, w := range connectWays[connector] {
		if !w.Sealed() {
			continue
		}
		for _, f := range w.Form.Fields {
			if f.Key == "host" {
				return f.Default
			}
		}
	}
	return ""
}

// SealedWay is the connector's way for an account whose stored credential is a typed secret, empty when it has none.
func SealedWay(connector string) string {
	for _, w := range connectWays[connector] {
		if w.Sealed() {
			return w.ID
		}
	}
	return ""
}
