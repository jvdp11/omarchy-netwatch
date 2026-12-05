// Use non-markup delimiters at shared display sinks. Keep raw values in
// notification action arguments, where they're data for the log and filters.
function sharedText(value) {
    return String(value).replace(/</g, "\u2039").replace(/>/g, "\u203a")
}
