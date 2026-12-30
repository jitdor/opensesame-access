package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// notifier delivers short text messages to a Telegram group via the Bot API.
// It is optional: newNotifier returns nil when unconfigured, and every method is
// nil-safe so callers need no guard.
type notifier struct {
	token  string
	chatID string
	client *http.Client
	ch     chan string
}

// newNotifier returns a running notifier, or nil if token or chatID is empty
// (feature disabled). The HTTP client uses the default transport, which honours
// HTTPS_PROXY — useful where api.telegram.org is not directly reachable.
func newNotifier(token, chatID string) *notifier {
	if token == "" || chatID == "" {
		return nil
	}
	n := &notifier{
		token:  token,
		chatID: chatID,
		client: &http.Client{Timeout: 10 * time.Second},
		ch:     make(chan string, 64),
	}
	go n.run()
	return n
}

func (n *notifier) run() {
	for msg := range n.ch {
		n.send(msg)
	}
}

// notify queues a message without blocking. Messages are dropped (with a log
// line) if the queue is full, so notification trouble never stalls the server.
func (n *notifier) notify(text string) {
	if n == nil {
		return
	}
	select {
	case n.ch <- text:
	default:
		log.Printf("telegram: queue full, dropping notification")
	}
}

func (n *notifier) send(text string) {
	// A numeric group id must be sent as a JSON number; an @channelusername as a
	// string. Emit whichever the configured chat_id is.
	var body []byte
	var err error
	if id, perr := strconv.ParseInt(n.chatID, 10, 64); perr == nil {
		body, err = json.Marshal(struct {
			ChatID int64  `json:"chat_id"`
			Text   string `json:"text"`
		}{id, text})
	} else {
		body, err = json.Marshal(struct {
			ChatID string `json:"chat_id"`
			Text   string `json:"text"`
		}{n.chatID, text})
	}
	if err != nil {
		log.Printf("telegram encode: %v", err)
		return
	}
	endpoint := "https://api.telegram.org/bot" + n.token + "/sendMessage"
	resp, err := n.client.Post(endpoint, "application/json", bytes.NewReader(body))
	if err != nil {
		log.Printf("telegram send: %v", n.redact(err))
		return
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
	if resp.StatusCode != http.StatusOK {
		log.Printf("telegram send: status %s", resp.Status)
	}
}

// redact renders err for the log without the bot token. The token is part of
// the request URL, and net/http's *url.Error prints that URL, so a failed send
// would otherwise write a live credential to the journal.
func (n *notifier) redact(err error) string {
	var uerr *url.Error
	if errors.As(err, &uerr) {
		err = uerr.Err
	}
	return strings.ReplaceAll(err.Error(), n.token, "[redacted]")
}
