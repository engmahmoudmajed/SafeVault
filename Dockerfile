# .NET 10 SDK for building
FROM mcr.microsoft.com/dotnet/sdk:10.0-preview AS build
WORKDIR /src

# Copy csproj and restore dependencies
COPY src/SafeVault/SafeVault.csproj src/SafeVault/
RUN dotnet restore src/SafeVault/SafeVault.csproj

# Copy everything else and build
COPY . .
RUN dotnet build src/SafeVault/SafeVault.csproj -c Release -o /app/build

# Publish
FROM build AS publish
RUN dotnet publish src/SafeVault/SafeVault.csproj -c Release -o /app/publish /p:UseAppHost=false

# Runtime image
FROM mcr.microsoft.com/dotnet/aspnet:10.0-preview AS runtime
WORKDIR /app

# Create non-root user for security
RUN adduser --disabled-password --gecos "" --home "/nonexistent" --shell "/sbin/nologin" --no-create-home --uid 10001 appuser

# Copy published files
COPY --from=publish /app/publish .

# Set proper permissions
RUN chown -R appuser:appuser /app

# Switch to non-root user
USER appuser

# Expose port
EXPOSE 8080
EXPOSE 8443

# Health check
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
    CMD curl -f http://localhost:8080/health || exit 1

ENTRYPOINT ["dotnet", "SafeVault.dll"]
