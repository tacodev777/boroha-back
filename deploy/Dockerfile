# Сборка из корня репозитория: docker build -f solution/deploy/Dockerfile -t qr-doc-auth .
FROM node:22-alpine AS web
WORKDIR /web
COPY frontend/package*.json ./
RUN npm ci
COPY frontend/ ./
# по умолчанию vite кладёт сборку в wwwroot API; в контейнере собираем в отдельную папку
RUN npx vite build --outDir /out --emptyOutDir

FROM mcr.microsoft.com/dotnet/sdk:10.0 AS api
WORKDIR /src
COPY solution/src/ ./
RUN dotnet publish QrDocAuth.Api/QrDocAuth.Api.csproj -c Release -o /app --no-self-contained
COPY --from=web /out /app/wwwroot

FROM mcr.microsoft.com/dotnet/aspnet:10.0 AS runtime
WORKDIR /app
COPY --from=api /app ./
ENV ASPNETCORE_URLS=http://+:8080 \
    Database__AutoMigrate=true
EXPOSE 8080
USER $APP_UID
ENTRYPOINT ["dotnet", "QrDocAuth.Api.dll"]
