FROM mcr.microsoft.com/dotnet/sdk:10.0 AS build
WORKDIR /src

ARG APP_VERSION=0.1.0
ARG GIT_COMMIT=local

COPY . .

RUN dotnet restore PkiFuzzer.slnx

RUN dotnet publish PkiFuzzer.Web/PkiFuzzer.Web/PkiFuzzer.Web.csproj \
    -c Release \
    -o /app/publish \
    /p:Version=$APP_VERSION \
    /p:AssemblyVersion=$APP_VERSION.0 \
    /p:FileVersion=$APP_VERSION.0 \
    /p:InformationalVersion=$APP_VERSION+$GIT_COMMIT

FROM mcr.microsoft.com/dotnet/aspnet:10.0 AS runtime
WORKDIR /app

ENV ASPNETCORE_URLS=http://+:8080
ENV ASPNETCORE_ENVIRONMENT=Production

COPY --from=build /app/publish .

EXPOSE 8080

ENTRYPOINT ["dotnet", "PkiFuzzer.Web.dll"]