package mattermost

import "viakelso.com/kelso/connectors/kit"

// PostFiles exposes postFiles to the package's external tests: the file references of a post in channel with ids.
func PostFiles(channel string, ids []string) []kit.FileRef {
	refs, _ := postFiles(mmPost{ChannelID: channel, FileIDs: ids})
	return refs
}
