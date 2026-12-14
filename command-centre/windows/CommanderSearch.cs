namespace SafeYolo.Commander;

internal static class CommanderSearch
{
    internal static bool Matches(string query, params string[] fields) =>
        query.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries).All(term =>
            fields.Any(field => field.Contains(term, StringComparison.OrdinalIgnoreCase)));
}
