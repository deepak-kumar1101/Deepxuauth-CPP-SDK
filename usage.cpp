       // ========================================

       //   CODE FOR USAGE REFERENCE IN PANEL

       // ========================================         


#include <iostream>
#include "DXA.hpp"

int main() {
    std::cout << "========================================\n";
    std::cout << "    DXA Auth - C++ Native Client Demo   \n";
    std::cout << "========================================\n\n";

    // 🔑 WRITE YOUR CREDENTIALS HERE:
    std::string appName = "MyApp";             
    std::string secret  = "DXA-MASTER-SECRET"; 
    std::string version = "1.0";             

    DXAAuth::DXA dxa(appName, secret, version);

    std::cout << "[+] Initializing DXA C++ SDK...\n";
    dxa.init(); 

    std::cout << "[+] Hardware ID (HWID): " << DXAAuth::DXA::getHWID() << "\n\n";

  
    std::string username, password;
    std::cout << "Enter Username: ";
    std::cin >> username;
    std::cout << "Enter Password: ";
    std::cin >> password;

    std::cout << "\n[+] Authenticating with server...\n";
    DXAAuth::LoginResult result = dxa.login(username, password);

    if (result.success) {
        std::cout << "\n========================================\n";
        std::cout << "        AUTHENTICATION SUCCESSFUL       \n";
        std::cout << "========================================\n";
        std::cout << "Welcome, " << result.user.username << "!\n";
        std::cout << "Subscription Tier : " << result.user.subscription << "\n";
        std::cout << "Expiry Date       : " << result.user.expiry << "\n\n";

       
        std::string apiKey = dxa.var("API_KEY");
        std::cout << "[+] Remote Variable (API_KEY): " << apiKey << "\n";
    } else {
        std::cout << "\n[!] Authentication Failed: " << result.message << "\n";
    }

    std::cout << "\nPress Enter to exit...";
    std::cin.ignore();
    std::cin.get();

    return 0;
}
