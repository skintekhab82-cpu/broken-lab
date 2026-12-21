FROM mcr.microsoft.com/dotnet/sdk:9.0 AS build
WORKDIR /src
COPY AuthlyXPanel.csproj ./
RUN dotnet restore
COPY . ./
RUN dotnet publish -c Release -o /app/publish --no-restore

FROM mcr.microsoft.com/dotnet/aspnet:9.0 AS runtime
WORKDIR /app
COPY --from=build /app/publish ./
ENV PORT=8080
ENV AUTHLYX_DATA_DIR=/app/data
EXPOSE 8080
ENTRYPOINT ["dotnet", "AuthlyXPanel.dll"]
