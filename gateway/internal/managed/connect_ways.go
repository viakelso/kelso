package managed

import "slices"

// SignInWay is one way in which a person can sign in at a service, in English words for people.
type SignInWay struct {
	ID          string // the connector's authorization variant, which never changes its meaning
	Description string
	Bot         bool     // it connects the OAuth app's bot, of which a service's own workspace has one, and not the person
	AsksFor     []string // what the service asks the person to allow
	Writes      bool     // that includes writing; otherwise the connection is made to read only, whatever the service grants
}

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
)

// connectWays are the OAuth sign-ins of each connector. The first is the one that runs when nobody chose: the broker then takes
// the manifest's first. The words say what the services' documentation says of the scopes that the manifest asks for, and more
// where that isn't clear, never less. Only a way with words can be chosen, because nobody could tell the person what they agree to.
var connectWays = map[string][]SignInWay{
	"github": {{ID: "oauth_app", Description: "Full access to repositories", AsksFor: []string{gitHubRepos, gitHubOrgs}, Writes: true}},
	"gitlab": {
		{ID: "oauth_app", Description: "To read and write",
			AsksFor: []string{"Read and change everything that your GitLab account can, in all your groups and projects, with code and packages"}, Writes: true},
		{ID: "oauth_app_read", Description: "Only to read",
			AsksFor: []string{"Read everything that your GitLab account can, in all your groups and projects, with code and packages"}},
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

// offeredWays are the ways in which an account can be connected at a connector now. first says that its default is among them.
func offeredWays(offers []SignInOffer, connector string) (ways []SignInWay, first bool) {
	for i, w := range connectWays[connector] {
		if connectOffer(offers, connector, w.ID) != nil {
			ways, first = append(ways, w), first || i == 0
		}
	}
	return ways, first
}
