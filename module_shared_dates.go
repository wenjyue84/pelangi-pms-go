package main

// Shared date / maths helpers used across analytics, reports, and calendar modules.
// All functions are unexported package-level helpers (single package, no conflicts).

import (
	"fmt"
	"math"
	"time"
)

var shortMonthNames = [13]string{
	"", "Jan", "Feb", "Mar", "Apr", "May", "Jun",
	"Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
}

// fmtDate formats t as YYYY-MM-DD (UTC).
func fmtDate(t time.Time) string {
	return fmt.Sprintf("%04d-%02d-%02d", t.Year(), int(t.Month()), t.Day())
}

// parseDateStr parses "YYYY-MM-DD" as UTC midnight. Returns zero time + false on error.
func parseDateStr(s string) (time.Time, bool) {
	var y, m, d int
	n, _ := fmt.Sscanf(s, "%d-%d-%d", &y, &m, &d)
	if n != 3 || m < 1 || m > 12 || d < 1 || d > 31 {
		return time.Time{}, false
	}
	return time.Date(y, time.Month(m), d, 0, 0, 0, 0, time.UTC), true
}

// isoWeekNum returns the ISO 8601 week number for t.
func isoWeekNum(t time.Time) int {
	_, wk := t.ISOWeek()
	return wk
}

// weekMonday returns the Monday of the ISO week containing t.
func weekMonday(t time.Time) time.Time {
	wd := t.Weekday()
	var diff int
	if wd == time.Sunday {
		diff = -6
	} else {
		diff = int(time.Monday) - int(wd)
	}
	return t.AddDate(0, 0, diff)
}

// monthKey returns "YYYY-MM" for t.
func monthKey(t time.Time) string {
	return fmt.Sprintf("%04d-%02d", t.Year(), int(t.Month()))
}

// fmtShortDate returns "Jan 2" for display labels.
func fmtShortDate(t time.Time) string {
	return fmt.Sprintf("%s %d", shortMonthNames[t.Month()], t.Day())
}

// monthLabel returns "Jan 2026".
func monthLabel(t time.Time) string {
	return fmt.Sprintf("%s %d", shortMonthNames[t.Month()], t.Year())
}

// weekLabel returns "Week N (Mon - Sun)" for the week containing t.
func weekLabel(t time.Time) string {
	mon := weekMonday(t)
	sun := mon.AddDate(0, 0, 6)
	return fmt.Sprintf("Week %d (%s - %s)", isoWeekNum(t), fmtShortDate(mon), fmtShortDate(sun))
}

// roundFloat rounds f to `places` decimal places.
func roundFloat(f float64, places int) float64 {
	factor := math.Pow(10, float64(places))
	return math.Round(f*factor) / factor
}

// dayEndUTC returns t with clock set to 23:59:59.999 UTC.
func dayEndUTC(t time.Time) time.Time {
	return time.Date(t.Year(), t.Month(), t.Day(), 23, 59, 59, 999_000_000, time.UTC)
}
