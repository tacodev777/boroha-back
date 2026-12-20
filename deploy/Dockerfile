FROM mcr.microsoft.com/dotnet/sdk:10.0 AS api
WORKDIR /src
COPY src/ ./
RUN dotnet publish QrDocAuth.Api/QrDocAuth.Api.csproj -c Release -o /app --no-self-contained

FROM mcr.microsoft.com/dotnet/aspnet:10.0 AS runtime
WORKDIR /app
COPY --from=api /app ./
ENV ASPNETCORE_URLS=http://+:8080 \
    Database__AutoMigrate=true
EXPOSE 8080
USER $APP_UID
ENTRYPOINT ["dotnet", "QrDocAuth.Api.dll"]
