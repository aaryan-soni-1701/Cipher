package pairing

import (
	"crypto/rand"
	"math/big"
)

var (
	adjectives = []string{"Amber", "Blue", "Brave", "Bright", "Calm", "Clever", "Coral", "Cosmic",
		"Crimson", "Dusty", "Gentle", "Golden", "Green", "Happy", "Jolly", "Lucky",
		"Mellow", "Misty", "Noble", "Olive", "Quick", "Quiet", "Rapid", "Rosy",
		"Silver", "Sleepy", "Snowy", "Sunny", "Swift", "Teal", "Velvet", "Witty"}
	animals = []string{"Badger", "Bear", "Beaver", "Bison", "Crane", "Dolphin", "Eagle", "Falcon",
		"Ferret", "Fox", "Gecko", "Hare", "Heron", "Koala", "Lemur", "Lynx",
		"Marten", "Moose", "Narwhal", "Otter", "Owl", "Panda", "Penguin", "Puffin",
		"Raven", "Seal", "Sparrow", "Swan", "Tiger", "Turtle", "Walrus", "Wolf"}
)

// RandomName returns a display name like "Blue Otter". It is chosen fresh
// each launch and reveals nothing about the user or the computer.
func RandomName() string { return pick(adjectives) + " " + pick(animals) }

func pick(words []string) string {
	n, err := rand.Int(rand.Reader, big.NewInt(int64(len(words))))
	if err != nil {
		panic("pairing: no randomness: " + err.Error())
	}
	return words[n.Int64()]
}
