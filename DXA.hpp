#pragma once
#include <iostream>
#include <string>
#include <vector>
#include <map>
#include <sstream>
#include <algorithm>
#include <future>
#include <memory>

#ifdef _WIN32
#include <windows.h>
#include <wininet.h>
#include <iphlpapi.h>
#pragma comment(lib, "wininet.lib")
#pragma comment(lib, "iphlpapi.lib")
#else
#include <cstdlib>
#include <unistd.h>
#endif

namespace DXAAuth {

    struct UserData {
        std::string username;
        std::string subscription;
        std::string expiry;
    };

    struct LoginResult {
        bool success = false;
        std::string message;
        UserData user;
    };

    struct RegisterResult {
        bool success = false;
        std::string message;
    };

    struct ApiResponse {
        bool success = false;
        std::string message;
        std::string username;
        std::string subscription;
        std::string expiry;
        std::string serverVersion;
        std::string value;
        std::map<std::string, std::string> variables;
    };

    class DXA {
    private:
        std::string appName;
        std::string secret;
        std::string version;
        std::string apiUrl;

        bool isInitialized = false;
        bool isLoggedIn = false;
        UserData user;
        std::string responseMessage;
        std::map<std::string, std::string> variables;
        bool isApplicationActive = false;
        bool isVersionCorrect = false;
        std::string serverVersion;

        // String Helpers & JSON Escaping
        static std::string trim(const std::string& str) {
            size_t first = str.find_first_not_of(" \t\n\r");
            if (first == std::string::npos) return "";
            size_t last = str.find_last_not_of(" \t\n\r");
            return str.substr(first, (last - first + 1));
        }

        static std::string stripQuotes(const std::string& str) {
            std::string s = trim(str);
            if (s.length() >= 2 && s.front() == '"' && s.back() == '"') {
                return s.substr(1, s.length() - 2);
            }
            return s;
        }

        static std::string escapeJson(const std::string& input) {
            std::ostringstream ss;
            for (char c : input) {
                switch (c) {
                case '\\': ss << "\\\\"; break;
                case '"':  ss << "\\\""; break;
                case '\n': ss << "\\n"; break;
                case '\r': ss << "\\r"; break;
                case '\t': ss << "\\t"; break;
                default:   ss << c; break;
                }
            }
            return ss.str();
        }

        static std::vector<std::string> splitTopLevelPairs(const std::string& json) {
            std::vector<std::string> pairs;
            int depth = 0;
            size_t start = 0;

            for (size_t i = 0; i < json.length(); ++i) {
                char c = json[i];
                if (c == '{' || c == '[') depth++;
                else if (c == '}' || c == ']') depth--;
                else if (c == ',' && depth == 0) {
                    pairs.push_back(trim(json.substr(start, i - start)));
                    start = i + 1;
                }
            }
            if (start < json.length()) {
                pairs.push_back(trim(json.substr(start)));
            }
            return pairs;
        }

        static std::map<std::string, std::string> parseVariables(std::string json) {
            std::map<std::string, std::string> dict;
            json = trim(json);
            if (json.empty() || json.front() != '{' || json.back() != '}') return dict;
            json = trim(json.substr(1, json.length() - 2));

            auto pairs = splitTopLevelPairs(json);
            for (const auto& pair : pairs) {
                size_t colon = pair.find(':');
                if (colon == std::string::npos) continue;
                std::string k = stripQuotes(pair.substr(0, colon));
                std::string v = stripQuotes(pair.substr(colon + 1));
                dict[k] = v;
            }
            return dict;
        }

        static ApiResponse parseJson(std::string json) {
            ApiResponse res;
            json = trim(json);
            if (json.empty() || json.front() != '{' || json.back() != '}') return res;
            json = trim(json.substr(1, json.length() - 2));

            auto pairs = splitTopLevelPairs(json);
            for (const auto& pair : pairs) {
                size_t colon = pair.find(':');
                if (colon == std::string::npos) continue;

                std::string key = stripQuotes(pair.substr(0, colon));
                std::string val = trim(pair.substr(colon + 1));

                std::string keyLower = key;
                std::transform(keyLower.begin(), keyLower.end(), keyLower.begin(), ::tolower);

                if (val.length() >= 2 && val.front() == '"' && val.back() == '"') {
                    val = val.substr(1, val.length() - 2);
                }

                if (keyLower == "success") res.success = (val == "true" || val == "TRUE");
                else if (keyLower == "message") res.message = val;
                else if (keyLower == "username") res.username = val;
                else if (keyLower == "subscription") res.subscription = val;
                else if (keyLower == "expiry") res.expiry = val;
                else if (keyLower == "serverversion") res.serverVersion = val;
                else if (keyLower == "value") res.value = val;
                else if (keyLower == "variables" && val.front() == '{' && val.back() == '}') {
                    res.variables = parseVariables(val);
                }
            }
            return res;
        }

        // Native HTTP POST Client using Windows WinINet API
        ApiResponse sendRequest(const std::string& endpoint, const std::string& jsonPayload) {
            ApiResponse res;
#ifdef _WIN32
            HINTERNET hSession = InternetOpenA("DXA_CPP_SDK/1.0", INTERNET_OPEN_TYPE_PRECONFIG, NULL, NULL, 0);
            if (!hSession) {
                res.success = false;
                res.message = "Network error: Failed to initialize WinINet session";
                return res;
            }

            std::string url = apiUrl + "/" + endpoint;
            std::string host = "deepxauth.pages.dev";
            std::string path = "/" + endpoint;
            INTERNET_PORT port = INTERNET_DEFAULT_HTTPS_PORT;
            DWORD flags = INTERNET_FLAG_SECURE | INTERNET_FLAG_RELOAD | INTERNET_FLAG_DONT_CACHE;

            if (url.find("https://") == 0) {
                std::string rest = url.substr(8);
                size_t slash = rest.find('/');
                if (slash != std::string::npos) {
                    host = rest.substr(0, slash);
                    path = rest.substr(slash);
                } else {
                    host = rest;
                    path = "/";
                }
            }

            HINTERNET hConnect = InternetConnectA(hSession, host.c_str(), port, NULL, NULL, INTERNET_SERVICE_HTTP, 0, 0);
            if (!hConnect) {
                InternetCloseHandle(hSession);
                res.success = false;
                res.message = "Network error: Connection failed to " + host;
                return res;
            }

            HINTERNET hRequest = HttpOpenRequestA(hConnect, "POST", path.c_str(), NULL, NULL, NULL, flags, 0);
            if (!hRequest) {
                InternetCloseHandle(hConnect);
                InternetCloseHandle(hSession);
                res.success = false;
                res.message = "Network error: Failed to open HTTP POST request";
                return res;
            }

            std::string headers = "Content-Type: application/json\r\n";
            BOOL sent = HttpSendRequestA(hRequest, headers.c_str(), (DWORD)headers.length(), (LPVOID)jsonPayload.c_str(), (DWORD)jsonPayload.length());

            if (sent) {
                std::string responseString;
                char buffer[4096];
                DWORD bytesRead = 0;
                while (InternetReadFile(hRequest, buffer, sizeof(buffer) - 1, &bytesRead) && bytesRead > 0) {
                    buffer[bytesRead] = '\0';
                    responseString += buffer;
                }
                res = parseJson(responseString);
            } else {
                res.success = false;
                res.message = "Network error: Request failed (Code " + std::to_string(GetLastError()) + ")";
            }

            InternetCloseHandle(hRequest);
            InternetCloseHandle(hConnect);
            InternetCloseHandle(hSession);
#else
            res.success = false;
            res.message = "Platform error: Requires Windows WinINet API";
#endif
            return res;
        }

        std::string formatErrorMessage(const std::string& errorMsg, const std::string& operation) {
            if (errorMsg.empty()) return operation + " failed";

            std::string upper = errorMsg;
            std::transform(upper.begin(), upper.end(), upper.begin(), ::toupper);

            if (operation == "login") {
                if (upper.find("INVALID_CREDENTIALS") != std::string::npos || upper.find("INVALID CREDENTIALS") != std::string::npos)
                    return "Invalid username or password";
                if (upper.find("HWID_MISMATCH") != std::string::npos || upper.find("HWID MISMATCH") != std::string::npos)
                    return "HWID mismatch. Please contact support to reset your HWID";
                if (upper.find("BANNED") != std::string::npos || upper.find("SUSPENDED") != std::string::npos)
                    return "Account has been banned or suspended";
                if (upper.find("EXPIRED") != std::string::npos || upper.find("LICENSE_EXPIRED") != std::string::npos)
                    return "Subscription has expired";
                if (upper.find("APPLICATION_PAUSED") != std::string::npos || upper.find("PAUSED") != std::string::npos)
                    return "Application is currently paused by administrator";
            } else if (operation == "register") {
                if (upper.find("INVALID OR USED LICENSE") != std::string::npos || upper.find("INVALID_LICENSE") != std::string::npos)
                    return "Invalid or already used license key";
                if (upper.find("USERNAME TAKEN") != std::string::npos || upper.find("USERNAME_TAKEN") != std::string::npos)
                    return "Username is already taken";
                if (upper.find("EXPIRED") != std::string::npos || upper.find("LICENSE_EXPIRED") != std::string::npos)
                    return "License key has expired";
            }
            return errorMsg;
        }

        void showError(const std::string& title, const std::string& message) {
            std::cerr << "\n╔" << std::string(70, '=') << "╗\n";
            std::cerr << "║ " << title;
            if (title.length() < 69) std::cerr << std::string(69 - title.length(), ' ');
            std::cerr << " ║\n╠" << std::string(70, '=') << "╣\n";

            std::stringstream ss(message);
            std::string line;
            while (std::getline(ss, line, '\n')) {
                std::cerr << "║ " << line;
                if (line.length() < 69) std::cerr << std::string(69 - line.length(), ' ');
                std::cerr << " ║\n";
            }
            std::cerr << "╚" << std::string(70, '=') << "╝\n\n";
        }

        bool checkIfPaused() {
            std::string json = "{\"secret\":\"" + escapeJson(secret) + "\",\"appName\":\"" + escapeJson(appName) + "\"}";
            ApiResponse res = sendRequest("isapplicationpaused", json);
            return res.success && res.message == "APPLICATION_PAUSED";
        }

        struct VersionResult { bool isValid; std::string serverVersion; };
        VersionResult checkVersionWithDetails() {
            std::string json = "{\"secret\":\"" + escapeJson(secret) + "\",\"appName\":\"" + escapeJson(appName) + "\",\"appVersion\":\"" + escapeJson(version) + "\"}";
            ApiResponse res = sendRequest("versioncheck", json);
            if (res.success && res.message == "VERSION_OK") return { true, version };
            if (res.message == "VERSION_MISMATCH") return { false, res.serverVersion.empty() ? "Unknown" : res.serverVersion };
            return { true, version };
        }

        bool loadApplicationVariables() {
            std::string json = "{\"secret\":\"" + escapeJson(secret) + "\",\"appName\":\"" + escapeJson(appName) + "\"}";
            ApiResponse res = sendRequest("getvariables", json);
            if (res.success && res.message != "NO_VARIABLES" && !res.variables.empty()) {
                variables = res.variables;
                return true;
            }
            return false;
        }

        void loadUserVariables() {
            if (isLoggedIn && !user.username.empty()) {
                getVariable("user_" + user.username + "_settings");
                getVariable("permissions_" + user.subscription);
            }
        }

    public:
        DXA(std::string appName, std::string secret, std::string version, std::string apiUrl = "https://deepxauth.pages.dev")
            : appName(appName), secret(secret), version(version), apiUrl(apiUrl) {
            if (this->apiUrl.back() == '/') this->apiUrl.pop_back();
        }

        // Public Getters
        std::string getAppName() const { return appName; }
        std::string getSecret() const { return secret; }
        std::string getVersion() const { return version; }
        std::string getApiUrl() const { return apiUrl; }
        bool getIsInitialized() const { return isInitialized; }
        bool getIsLoggedIn() const { return isLoggedIn; }
        UserData getUser() const { return user; }
        std::string getResponseMessage() const { return responseMessage; }
        std::string getResponse() const { return responseMessage; }
        std::map<std::string, std::string> getVariables() const { return variables; }
        bool getIsApplicationActive() const { return isApplicationActive; }
        bool getIsVersionCorrect() const { return isVersionCorrect; }
        std::string getServerVersion() const { return serverVersion; }

        // Get Hardware Identification (HWID)
        static std::string getHWID() {
#ifdef _WIN32
            char compName[MAX_COMPUTERNAME_LENGTH + 1];
            DWORD size = sizeof(compName);
            std::string name = GetComputerNameA(compName, &size) ? compName : "WIN_HOST";

            DWORD serial = 0;
            GetVolumeInformationA("C:\\", NULL, 0, &serial, NULL, NULL, NULL, 0);

            std::stringstream ss;
            ss << "HWID_CPP_" << name << "_" << std::hex << serial;
            return ss.str();
#else
            return "HWID_CPP_NATIVE_1337";
#endif
        }

        // Initialize SDK
        void init() {
            if (appName.empty() || secret.empty() || version.empty()) {
                showError("DXA Auth Error", "AppName/Secret/Version missing");
                exit(0);
            }

            bool paused = checkIfPaused();
            if (paused) {
                showError("Application Paused", "Application is currently paused by administrator");
                exit(0);
            }
            isApplicationActive = !paused;

            auto vCheck = checkVersionWithDetails();
            isVersionCorrect = vCheck.isValid;
            serverVersion = vCheck.serverVersion;

            if (!isVersionCorrect) {
                showError("Update Required", "Version mismatch!\n\nYour version: " + version + "\nServer version: " + serverVersion + "\n\nPlease update.");
                exit(0);
            }

            loadApplicationVariables();
            isInitialized = true;
            responseMessage = "DXA SDK Initialized successfully!";
        }

        // Login User
        LoginResult login(const std::string& username, const std::string& password) {
            responseMessage = "";
            LoginResult res;

            if (!isInitialized) {
                init();
            }

            std::string hwid = getHWID();
            std::string json = "{\"username\":\"" + escapeJson(username) +
                "\",\"password\":\"" + escapeJson(password) +
                "\",\"secret\":\"" + escapeJson(secret) +
                "\",\"appName\":\"" + escapeJson(appName) +
                "\",\"appVersion\":\"" + escapeJson(version) +
                "\",\"hwid\":\"" + escapeJson(hwid) + "\"}";

            ApiResponse apiRes = sendRequest("login", json);

            if (apiRes.success) {
                isLoggedIn = true;
                user.username = apiRes.username;
                user.subscription = apiRes.subscription;
                user.expiry = apiRes.expiry;

                loadUserVariables();
                responseMessage = "Login successful! Welcome, " + user.username;

                res.success = true;
                res.message = responseMessage;
                res.user = user;
            } else {
                responseMessage = formatErrorMessage(apiRes.message, "login");
                res.success = false;
                res.message = responseMessage;
            }
            return res;
        }

        // Register User with License
        RegisterResult registerUser(const std::string& username, const std::string& password, const std::string& license) {
            responseMessage = "";
            RegisterResult res;

            if (!isInitialized) {
                init();
            }

            std::string hwid = getHWID();
            std::string json = "{\"username\":\"" + escapeJson(username) +
                "\",\"password\":\"" + escapeJson(password) +
                "\",\"licenseKey\":\"" + escapeJson(license) +
                "\",\"secret\":\"" + escapeJson(secret) +
                "\",\"appName\":\"" + escapeJson(appName) +
                "\",\"appVersion\":\"" + escapeJson(version) +
                "\",\"hwid\":\"" + escapeJson(hwid) + "\"}";

            ApiResponse apiRes = sendRequest("register", json);

            if (apiRes.success) {
                responseMessage = "Registration successful! You can login now";
                res.success = true;
                res.message = responseMessage;
            } else {
                responseMessage = formatErrorMessage(apiRes.message, "register");
                res.success = false;
                res.message = responseMessage;
            }
            return res;
        }

        // Fetch variable from local cache
        std::string var(const std::string& varName) {
            auto it = variables.find(varName);
            if (it != variables.end()) return it->second;
            return "VARIABLE_NOT_FOUND";
        }

        // Fetch variable from server
        std::string getVariable(const std::string& varName) {
            if (variables.count(varName)) return variables[varName];

            std::string json = "{\"secret\":\"" + escapeJson(secret) +
                "\",\"appName\":\"" + escapeJson(appName) +
                "\",\"appVersion\":\"" + escapeJson(version) +
                "\",\"varName\":\"" + escapeJson(varName) + "\"}";

            ApiResponse apiRes = sendRequest("getvariable", json);
            if (apiRes.success && !apiRes.value.empty()) {
                variables[varName] = apiRes.value;
                return apiRes.value;
            }
            return "";
        }

        // Refresh all application variables
        bool refreshVariables() {
            return loadApplicationVariables();
        }
    };
}
