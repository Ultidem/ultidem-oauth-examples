FROM mcr.microsoft.com/dotnet/sdk:10.0 AS build
WORKDIR /app
COPY UltidemExample.csproj ./
RUN dotnet restore
COPY *.cs ./
COPY wwwroot ./wwwroot
RUN dotnet publish -c Release -o /out

FROM mcr.microsoft.com/dotnet/aspnet:10.0
WORKDIR /app
COPY --from=build /out ./
EXPOSE 4012
CMD ["dotnet", "UltidemExample.dll"]
