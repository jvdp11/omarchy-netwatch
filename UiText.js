// Use non-markup delimiters at shared display sinks. Keep raw values in
// notification action arguments, where they're data for the log and filters.
function sharedText(value) {
    return String(value).replace(/</g, "\u2039").replace(/>/g, "\u203a")
}

// omarchy-notification-send reads a positional that starts with a known option
// as that option. An invisible word joiner in front keeps it text.
function positional(text) {
    return text.charAt(0) === "-" ? "\u2060" + text : text
}

function notificationHeadline(value) {
    return positional(sharedText(value).replace(/[\r\n]+/g, " ").slice(0, 200))
}

// The shell draws the body as markup and decodes entities before it picks the
// tags it allows, so escaping "<" would bring the tag back. Swap the brackets
// and break up entities instead.
function notificationBody(value) {
    return positional(sharedText(String(value || "").slice(0, 1000)).replace(/&(?=#?[a-z0-9]+;)/gi, "&\u2060"))
}
