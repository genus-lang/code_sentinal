// Benchmark fixture for JavaScript/TypeScript error-handling analysis.

export async function fetchSupplementaryCalendar(
  httpGet: (url: string) => Promise<{ data?: { submissionCalendar?: Record<string, number> } }>,
  username: string,
): Promise<Record<string, number> | null> {
  let submissionCalendar: Record<string, number> | null = null;
  try {
    const calRes = await httpGet(`https://example.com/${encodeURIComponent(username)}/calendar`);
    submissionCalendar = calRes.data?.submissionCalendar || {};
  } catch (e) {}
  return submissionCalendar;
}

export async function fetchSupplementaryCalendarLogged(
  httpGet: (url: string) => Promise<{ data?: { submissionCalendar?: Record<string, number> } }>,
  username: string,
): Promise<Record<string, number> | null> {
  try {
    const calRes = await httpGet(`https://example.com/${encodeURIComponent(username)}/calendar`);
    return calRes.data?.submissionCalendar || {};
  } catch (error) {
    console.warn(
      `Failed to fetch submission calendar for ${username}:`,
      error instanceof Error ? error.message : error,
    );
    return null;
  }
}
