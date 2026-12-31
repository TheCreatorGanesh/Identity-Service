using System.Collections;
using System.Data;
using System.Data.Common;
using System.Diagnostics.CodeAnalysis;
using IdentityService.Core.Models;
using IdentityService.Infrastructure.Persistence;

namespace IdentityService.UnitTests.Fakes;

/// <summary>
/// Lightweight in-memory database fake implementing <see cref="IDbConnectionFactory"/>
/// for testing PostgreSQL OAuth 2.0 repositories without a live database instance.
/// </summary>
internal sealed class FakeOAuthDb : IDbConnectionFactory
{
    public Dictionary<string, OAuthClientRecord> Clients { get; } = new(StringComparer.Ordinal);
    public Dictionary<string, OAuthAuthorizationCodeRecord> AuthorizationCodes { get; } = new(StringComparer.Ordinal);
    public Dictionary<Guid, OAuthRefreshTokenRecord> RefreshTokens { get; } = new();
    public bool ThrowOnExecute { get; set; }

    public Task<DbConnection> CreateOpenConnectionAsync(CancellationToken cancellationToken = default)
        => Task.FromResult<DbConnection>(new FakeDbConnection(this));

    private sealed class FakeDbConnection(FakeOAuthDb db) : DbConnection
    {
        private string _connectionString = "Host=fake";
        [AllowNull]
        public override string ConnectionString { get => _connectionString; set => _connectionString = value ?? string.Empty; }
        public override string Database => "fake_identity";
        public override string DataSource => "fake";
        public override string ServerVersion => "16.0";
        public override ConnectionState State => ConnectionState.Open;
        public override void ChangeDatabase(string databaseName) { }
        public override void Close() { }
        public override void Open() { }

        protected override DbTransaction BeginDbTransaction(IsolationLevel isolationLevel)
            => new FakeDbTransaction(this);

        protected override DbCommand CreateDbCommand()
            => new FakeDbCommand(db, this);
    }

    private sealed class FakeDbTransaction(DbConnection connection) : DbTransaction
    {
        public bool Committed { get; private set; }
        public bool RolledBack { get; private set; }
        public override IsolationLevel IsolationLevel => IsolationLevel.ReadCommitted;
        protected override DbConnection DbConnection => connection;
        public override void Commit() => Committed = true;
        public override void Rollback() => RolledBack = true;
    }

    private sealed class FakeDbCommand(FakeOAuthDb db, DbConnection connection) : DbCommand
    {
        private readonly FakeDbParameterCollection _parameters = new();
        private string _commandText = string.Empty;

        [AllowNull]
        public override string CommandText { get => _commandText; set => _commandText = value ?? string.Empty; }
        public override int CommandTimeout { get; set; } = 30;
        public override CommandType CommandType { get; set; } = CommandType.Text;
        public override bool DesignTimeVisible { get; set; }
        public override UpdateRowSource UpdatedRowSource { get; set; }
        protected override DbConnection? DbConnection { get; set; } = connection;
        protected override DbParameterCollection DbParameterCollection => _parameters;
        protected override DbTransaction? DbTransaction { get; set; }
        public override void Cancel() { }
        public override void Prepare() { }
        protected override DbParameter CreateDbParameter() => new FakeDbParameter();

        private T GetParam<T>(string name)
        {
            var p = _parameters.Find(name) ?? throw new InvalidOperationException($"Missing parameter {name}");
            return p.Value is DBNull or null ? default! : (T)p.Value;
        }

        private T? GetNullableParam<T>(string name) where T : struct
        {
            var p = _parameters.Find(name);
            return p?.Value is null or DBNull ? null : (T)p.Value;
        }

        private string? GetNullableStringParam(string name)
        {
            var p = _parameters.Find(name);
            return p?.Value is null or DBNull ? null : (string)p.Value;
        }

        public override int ExecuteNonQuery()
        {
            if (db.ThrowOnExecute)
            {
                throw new InvalidOperationException("Simulated DB failure");
            }

            if (_commandText.Contains("INSERT INTO oauth_clients", StringComparison.Ordinal))
            {
                var now = DateTimeOffset.UtcNow;
                var client = new OAuthClientRecord(
                    ClientId: GetParam<string>("@ClientId"),
                    ClientName: GetParam<string>("@ClientName"),
                    ClientSecretHash: GetNullableStringParam("@ClientSecretHash"),
                    RedirectUris: GetParam<string[]>("@RedirectUris"),
                    AllowedGrantTypes: GetParam<string[]>("@AllowedGrantTypes"),
                    AllowedScopes: GetParam<string[]>("@AllowedScopes"),
                    IsConfidential: GetParam<bool>("@IsConfidential"),
                    IsActive: GetParam<bool>("@IsActive"),
                    CreatedAt: now,
                    UpdatedAt: now);
                db.Clients[client.ClientId] = client;
                return 1;
            }

            if (_commandText.Contains("INSERT INTO oauth_authorization_codes", StringComparison.Ordinal))
            {
                var code = new OAuthAuthorizationCodeRecord(
                    Code: GetParam<string>("@Code"),
                    ClientId: GetParam<string>("@ClientId"),
                    UserId: GetParam<string>("@UserId"),
                    RedirectUri: GetParam<string>("@RedirectUri"),
                    Scopes: GetParam<string[]>("@Scopes"),
                    CodeChallenge: GetParam<string>("@CodeChallenge"),
                    CodeChallengeMethod: GetParam<string>("@CodeChallengeMethod"),
                    ExpiresAt: GetParam<DateTimeOffset>("@ExpiresAt"),
                    ConsumedAt: null,
                    CreatedAt: DateTimeOffset.UtcNow);
                db.AuthorizationCodes[code.Code] = code;
                return 1;
            }

            if (_commandText.Contains("UPDATE oauth_refresh_tokens", StringComparison.Ordinal)
                && _commandText.Contains("replaced_by_token_id = @ReplacedByTokenId", StringComparison.Ordinal))
            {
                var currentId = GetParam<Guid>("@CurrentId");
                var replacedBy = GetParam<Guid>("@ReplacedByTokenId");
                if (db.RefreshTokens.TryGetValue(currentId, out var existing) && existing.RevokedAt is null)
                {
                    db.RefreshTokens[currentId] = existing with
                    {
                        RevokedAt = DateTimeOffset.UtcNow,
                        ReplacedByTokenId = replacedBy
                    };
                    return 1;
                }

                return 0;
            }

            if (_commandText.Contains("UPDATE oauth_refresh_tokens", StringComparison.Ordinal)
                && _commandText.Contains("WHERE id = @Id", StringComparison.Ordinal))
            {
                var id = GetParam<Guid>("@Id");
                var revokedAt = GetParam<DateTimeOffset>("@RevokedAt");
                if (db.RefreshTokens.TryGetValue(id, out var existing) && existing.RevokedAt is null)
                {
                    db.RefreshTokens[id] = existing with { RevokedAt = revokedAt };
                    return 1;
                }

                return 0;
            }

            if (_commandText.Contains("UPDATE oauth_refresh_tokens", StringComparison.Ordinal)
                && _commandText.Contains("WHERE user_id = @UserId", StringComparison.Ordinal))
            {
                var userId = GetParam<string>("@UserId");
                var clientId = GetNullableStringParam("@ClientId");
                var count = 0;
                foreach (var key in db.RefreshTokens.Keys.ToList())
                {
                    var token = db.RefreshTokens[key];
                    if (token.UserId == userId
                        && (clientId is null || token.ClientId == clientId)
                        && token.RevokedAt is null)
                    {
                        db.RefreshTokens[key] = token with { RevokedAt = DateTimeOffset.UtcNow };
                        count++;
                    }
                }

                return count;
            }

            throw new NotSupportedException($"Unsupported SQL in FakeDbCommand.ExecuteNonQuery: {_commandText}");
        }

        public override object? ExecuteScalar()
        {
            if (db.ThrowOnExecute)
            {
                throw new InvalidOperationException("Simulated DB failure");
            }

            if (_commandText.Contains("FROM oauth_refresh_tokens", StringComparison.Ordinal)
                && _commandText.Contains("FOR UPDATE", StringComparison.Ordinal))
            {
                var id = GetParam<Guid>("@CurrentId");
                if (db.RefreshTokens.TryGetValue(id, out var token)
                    && token.RevokedAt is null
                    && token.ExpiresAt > DateTimeOffset.UtcNow)
                {
                    return token.Id;
                }

                return null;
            }

            throw new NotSupportedException($"Unsupported SQL in FakeDbCommand.ExecuteScalar: {_commandText}");
        }

        protected override DbDataReader ExecuteDbDataReader(CommandBehavior behavior)
        {
            if (db.ThrowOnExecute)
            {
                throw new InvalidOperationException("Simulated DB failure");
            }

            if (_commandText.Contains("FROM oauth_clients", StringComparison.Ordinal))
            {
                var clientId = GetParam<string>("@ClientId");
                if (db.Clients.TryGetValue(clientId, out var c))
                {
                    return FakeDbDataReader.SingleRow(new Dictionary<string, object?>
                    {
                        ["client_id"] = c.ClientId,
                        ["client_name"] = c.ClientName,
                        ["client_secret_hash"] = c.ClientSecretHash,
                        ["redirect_uris"] = c.RedirectUris.ToArray(),
                        ["allowed_grant_types"] = c.AllowedGrantTypes.ToArray(),
                        ["allowed_scopes"] = c.AllowedScopes.ToArray(),
                        ["is_confidential"] = c.IsConfidential,
                        ["is_active"] = c.IsActive,
                        ["created_at"] = c.CreatedAt,
                        ["updated_at"] = c.UpdatedAt
                    });
                }

                return FakeDbDataReader.Empty();
            }

            if (_commandText.Contains("UPDATE oauth_authorization_codes", StringComparison.Ordinal)
                && _commandText.Contains("SET consumed_at = NOW()", StringComparison.Ordinal))
            {
                var code = GetParam<string>("@Code");
                if (db.AuthorizationCodes.TryGetValue(code, out var record)
                    && record.ConsumedAt is null
                    && record.ExpiresAt > DateTimeOffset.UtcNow)
                {
                    var consumed = record with { ConsumedAt = DateTimeOffset.UtcNow };
                    db.AuthorizationCodes[code] = consumed;
                    return FakeDbDataReader.SingleRow(new Dictionary<string, object?>
                    {
                        ["code"] = consumed.Code,
                        ["client_id"] = consumed.ClientId,
                        ["user_id"] = consumed.UserId,
                        ["redirect_uri"] = consumed.RedirectUri,
                        ["scopes"] = consumed.Scopes.ToArray(),
                        ["code_challenge"] = consumed.CodeChallenge,
                        ["code_challenge_method"] = consumed.CodeChallengeMethod,
                        ["expires_at"] = consumed.ExpiresAt,
                        ["consumed_at"] = consumed.ConsumedAt,
                        ["created_at"] = consumed.CreatedAt
                    });
                }

                return FakeDbDataReader.Empty();
            }

            if (_commandText.Contains("INSERT INTO oauth_refresh_tokens", StringComparison.Ordinal))
            {
                var now = DateTimeOffset.UtcNow;
                var token = new OAuthRefreshTokenRecord(
                    Id: GetParam<Guid>("@Id"),
                    TokenHash: GetParam<string>("@TokenHash"),
                    ClientId: GetParam<string>("@ClientId"),
                    UserId: GetParam<string>("@UserId"),
                    Scopes: GetParam<string[]>("@Scopes"),
                    ExpiresAt: GetParam<DateTimeOffset>("@ExpiresAt"),
                    RevokedAt: GetNullableParam<DateTimeOffset>("@RevokedAt"),
                    ReplacedByTokenId: GetNullableParam<Guid>("@ReplacedByTokenId"),
                    CreatedAt: now);
                db.RefreshTokens[token.Id] = token;
                return ToRefreshTokenReader(token);
            }

            if (_commandText.Contains("FROM oauth_refresh_tokens", StringComparison.Ordinal)
                && _commandText.Contains("WHERE token_hash = @TokenHash", StringComparison.Ordinal))
            {
                var hash = GetParam<string>("@TokenHash");
                var match = db.RefreshTokens.Values.FirstOrDefault(t => t.TokenHash == hash);
                return match is null ? FakeDbDataReader.Empty() : ToRefreshTokenReader(match);
            }

            throw new NotSupportedException($"Unsupported SQL in FakeDbCommand.ExecuteDbDataReader: {_commandText}");
        }

        private static FakeDbDataReader ToRefreshTokenReader(OAuthRefreshTokenRecord t) =>
            FakeDbDataReader.SingleRow(new Dictionary<string, object?>
            {
                ["id"] = t.Id,
                ["token_hash"] = t.TokenHash,
                ["client_id"] = t.ClientId,
                ["user_id"] = t.UserId,
                ["scopes"] = t.Scopes.ToArray(),
                ["expires_at"] = t.ExpiresAt,
                ["revoked_at"] = t.RevokedAt,
                ["replaced_by_token_id"] = t.ReplacedByTokenId,
                ["created_at"] = t.CreatedAt
            });
    }

    private sealed class FakeDbParameter : DbParameter
    {
        private string _name = string.Empty;
        public override DbType DbType { get; set; }
        public override ParameterDirection Direction { get; set; } = ParameterDirection.Input;
        public override bool IsNullable { get; set; }
        [AllowNull]
        public override string ParameterName { get => _name; set => _name = value ?? string.Empty; }
        public override int Size { get; set; }
        [AllowNull]
        public override string SourceColumn { get; set; } = string.Empty;
        public override bool SourceColumnNullMapping { get; set; }
        public override object? Value { get; set; }
        public override void ResetDbType() { }
    }

    private sealed class FakeDbParameterCollection : DbParameterCollection
    {
        private readonly List<DbParameter> _items = new();
        public DbParameter? Find(string name) => _items.FirstOrDefault(p => p.ParameterName == name);
        public override int Count => _items.Count;
        public override object SyncRoot => ((ICollection)_items).SyncRoot;
        public override int Add(object value) { _items.Add((DbParameter)value); return _items.Count - 1; }
        public override void AddRange(Array values) { foreach (DbParameter p in values) { _items.Add(p); } }
        public override void Clear() => _items.Clear();
        public override bool Contains(object value) => _items.Contains((DbParameter)value);
        public override bool Contains(string value) => _items.Any(p => p.ParameterName == value);
        public override void CopyTo(Array array, int index) => ((ICollection)_items).CopyTo(array, index);
        public override IEnumerator GetEnumerator() => _items.GetEnumerator();
        public override int IndexOf(object value) => _items.IndexOf((DbParameter)value);
        public override int IndexOf(string parameterName) => _items.FindIndex(p => p.ParameterName == parameterName);
        public override void Insert(int index, object value) => _items.Insert(index, (DbParameter)value);
        public override void Remove(object value) => _items.Remove((DbParameter)value);
        public override void RemoveAt(int index) => _items.RemoveAt(index);
        public override void RemoveAt(string parameterName) => _items.RemoveAt(IndexOf(parameterName));
        protected override DbParameter GetParameter(int index) => _items[index];
        protected override DbParameter GetParameter(string parameterName) => _items[IndexOf(parameterName)];
        protected override void SetParameter(int index, DbParameter value) => _items[index] = value;
        protected override void SetParameter(string parameterName, DbParameter value) => _items[IndexOf(parameterName)] = value;
    }

    private sealed class FakeDbDataReader : DbDataReader
    {
        private readonly List<Dictionary<string, object?>> _rows;
        private readonly List<string> _columns;
        private int _index = -1;

        private FakeDbDataReader(List<Dictionary<string, object?>> rows)
        {
            _rows = rows;
            _columns = rows.Count > 0 ? rows[0].Keys.ToList() : new List<string>();
        }

        public static FakeDbDataReader Empty() => new(new List<Dictionary<string, object?>>());
        public static FakeDbDataReader SingleRow(Dictionary<string, object?> row) => new(new List<Dictionary<string, object?>> { row });

        public override bool Read() => ++_index < _rows.Count;
        public override Task<bool> ReadAsync(CancellationToken cancellationToken) => Task.FromResult(Read());
        public override int GetOrdinal(string name) => _columns.IndexOf(name);
        public override bool IsDBNull(int ordinal) => _rows[_index][_columns[ordinal]] is null or DBNull;
        public override string GetString(int ordinal) => (string)_rows[_index][_columns[ordinal]]!;
        public override bool GetBoolean(int ordinal) => (bool)_rows[_index][_columns[ordinal]]!;
        public override Guid GetGuid(int ordinal) => (Guid)_rows[_index][_columns[ordinal]]!;
        public override T GetFieldValue<T>(int ordinal) => (T)_rows[_index][_columns[ordinal]]!;
        public override object GetValue(int ordinal) => _rows[_index][_columns[ordinal]] ?? DBNull.Value;
        public override int FieldCount => _columns.Count;
        public override bool HasRows => _rows.Count > 0;
        public override bool IsClosed => false;
        public override int RecordsAffected => _rows.Count;
        public override int Depth => 0;
        public override object this[int ordinal] => GetValue(ordinal);
        public override object this[string name] => GetValue(GetOrdinal(name));
        public override byte GetByte(int ordinal) => (byte)GetValue(ordinal);
        public override long GetBytes(int ordinal, long dataOffset, byte[]? buffer, int bufferOffset, int length) => throw new NotSupportedException();
        public override char GetChar(int ordinal) => (char)GetValue(ordinal);
        public override long GetChars(int ordinal, long dataOffset, char[]? buffer, int bufferOffset, int length) => throw new NotSupportedException();
        public override string GetDataTypeName(int ordinal) => GetFieldType(ordinal).Name;
        public override DateTime GetDateTime(int ordinal) => (DateTime)GetValue(ordinal);
        public override decimal GetDecimal(int ordinal) => (decimal)GetValue(ordinal);
        public override double GetDouble(int ordinal) => (double)GetValue(ordinal);
        public override IEnumerator GetEnumerator() => _rows.GetEnumerator();
        public override Type GetFieldType(int ordinal) => _rows[_index][_columns[ordinal]]?.GetType() ?? typeof(object);
        public override float GetFloat(int ordinal) => (float)GetValue(ordinal);
        public override short GetInt16(int ordinal) => (short)GetValue(ordinal);
        public override int GetInt32(int ordinal) => (int)GetValue(ordinal);
        public override long GetInt64(int ordinal) => (long)GetValue(ordinal);
        public override string GetName(int ordinal) => _columns[ordinal];
        public override int GetValues(object[] values) => throw new NotSupportedException();
        public override bool NextResult() => false;
    }
}
