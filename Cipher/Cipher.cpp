#include <iostream>
#include <fstream>
#include <string>
#include <cstring>
#include <iomanip>
#include <cryptopp/hex.h>
#include <cryptopp/files.h>
#include <cryptopp/aes.h>
#include <cryptopp/modes.h>
#include <cryptopp/pwdbased.h>
#include <cryptopp/sha.h>
#include <cryptopp/osrng.h>
using namespace std;
using namespace CryptoPP;
const int KEY_SIZE = AES::DEFAULT_KEYLENGTH;    
const int BLOCK_SIZE = AES::BLOCKSIZE;           
const int SALT_SIZE = 8;                        

struct FileHeader {
    byte salt[SALT_SIZE];      
    byte iv[BLOCK_SIZE];       
};
// Генерация ключа из пароля
void DeriveKey(const string& password, const byte* salt, byte* key) {
    PKCS5_PBKDF2_HMAC<SHA256> pbkdf2;
    byte unused = 0;
    pbkdf2.DeriveKey(key, KEY_SIZE, unused, 
        reinterpret_cast<const byte*>(password.data()), password.size(),
        salt, SALT_SIZE, 10000);
}
// Шифрование файла
bool Encrypt(const string& in_file, const string& out_file, const string& password) {
    try {
        ifstream test(in_file, ios::binary);
        if (!test) {
            cerr << "ОШИБКА: Файл не найден: " << in_file << endl;
            return false;
        }
        test.close();
        // Генерация соли и IV
        AutoSeededRandomPool rng;
        FileHeader header;
        rng.GenerateBlock(header.salt, SALT_SIZE);
        rng.GenerateBlock(header.iv, BLOCK_SIZE);
        // Генерация ключа
        byte key[KEY_SIZE];
        DeriveKey(password, header.salt, key);
        // Настройка шифра
        CBC_Mode<AES>::Encryption enc;
        enc.SetKeyWithIV(key, KEY_SIZE, header.iv);
        // Шифрование
        ofstream out(out_file, ios::binary);
        out.write(reinterpret_cast<const char*>(&header), sizeof(header));
        FileSource(in_file.c_str(), true,
            new StreamTransformationFilter(enc,
                new FileSink(out_file.c_str(), true)));
        cout << "✓ Файл успешно зашифрован: " << out_file << endl;
        return true;
    } catch(const Exception& e) {
        cerr << "ОШИБКА шифрования: " << e.what() << endl;
        return false;
    }
}
// Дешифрование файла
bool Decrypt(const string& in_file, const string& out_file, const string& password) {
    try {
        ifstream in(in_file, ios::binary);
        if (!in) {
            cerr << "ОШИБКА: Файл не найден: " << in_file << endl;
            return false;
        }
        // Чтение заголовка
        FileHeader header;
        in.read(reinterpret_cast<char*>(&header), sizeof(header));
        in.close();
        // Генерация ключа
        byte key[KEY_SIZE];
        DeriveKey(password, header.salt, key);
        // Настройка дешифратора
        CBC_Mode<AES>::Decryption dec;
        dec.SetKeyWithIV(key, KEY_SIZE, header.iv);
        // Дешифрование
        FileSource(in_file.c_str(), true,
            new StreamTransformationFilter(dec,
                new FileSink(out_file.c_str())),
            sizeof(FileHeader));
        cout << "Файл успешно расшифрован: " << out_file << endl;
        return true;
    } catch(const Exception& e) {
        cerr << "ОШИБКА дешифрования: " << e.what() << endl;
        return false;
    }
}
string GetPassword() {
    string pass;
    cout << "Введите пароль: ";
    getline(cin, pass);
    return pass;
}

void PrintHelp() {
    cout << "  Cipher -e|-d -i ВХОДНОЙ_ФАЙЛ -o ВЫХОДНОЙ_ФАЙЛ [-p ПАРОЛЬ] [-h]\n\n";
    cout << "ОБЯЗАТЕЛЬНЫЕ ПАРАМЕТРЫ:\n";
    cout << left << setw(25) << "  -e, --encrypt" << "Режим ШИФРОВАНИЯ файла\n";
    cout << left << setw(25) << "  -d, --decrypt" << "Режим ДЕШИФРОВАНИЯ файла\n";
    cout << left << setw(25) << "  -i, --input ФАЙЛ" << "ВХОДНОЙ файл для обработки\n";
    cout << left << setw(25) << "  -o, --output ФАЙЛ" << "ВЫХОДНОЙ файл для результата\n\n";
    cout << left << setw(25) << "  -p, --password ТЕКСТ" << "Пароль для шифрования/дешифрования\n";
    cout << left << setw(25) << "  -h, --help" << "Вывод этой справки\n\n";
    cout << "ПРИМЕРЫ ИСПОЛЬЗОВАНИЯ:\n";
    cout << "──────────────────────────────────────────────────────────────────\n";
    cout << "  Шифрование файла с указанием пароля:\n";
    cout << "    > Cipher -e -i original.txt -o secret.enc -p Qwerty1234\n\n";
    
    cout << "  Шифрование файла с запросом пароля:\n";
    cout << "    > Cipher -e -i document.docx -o document.enc\n";
    cout << "    Введите пароль: ********\n\n";
    
    cout << "  Дешифрование файла:\n";
    cout << "    > Cipher -d -i secret.enc -o restored.txt -p Qwerty1234\n\n";
    
    cout << "  Получение справки:\n";
    cout << "    > Cipher -h\n";
    cout << "    > Cipher --help\n\n";
}
// Главная функция
int main(int argc, char* argv[]) {
    if (argc == 1) {
        PrintHelp();
        return 0;
    }
    string mode, in_file, out_file, pass;
    bool has_mode = false, has_in = false, has_out = false;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            PrintHelp();
            return 0;
        }
        else if (strcmp(argv[i], "-e") == 0 || strcmp(argv[i], "--encrypt") == 0) {
            mode = "encrypt";
            has_mode = true;
        }
        else if (strcmp(argv[i], "-d") == 0 || strcmp(argv[i], "--decrypt") == 0) {
            mode = "decrypt";
            has_mode = true;
        }
        else if (strcmp(argv[i], "-i") == 0 || strcmp(argv[i], "--input") == 0) {
            if (++i < argc) { in_file = argv[i]; has_in = true; }
            else {
                cerr << "ОШИБКА: Не указан входной файл после -i" << endl;
                PrintHelp();
                return 1;
            }
        }
        else if (strcmp(argv[i], "-o") == 0 || strcmp(argv[i], "--output") == 0) {
            if (++i < argc) { out_file = argv[i]; has_out = true; }
            else {
                cerr << "ОШИБКА: Не указан выходной файл после -o" << endl;
                PrintHelp();
                return 1;
            }
        }
        else if (strcmp(argv[i], "-p") == 0 || strcmp(argv[i], "--password") == 0) {
            if (++i < argc) pass = argv[i];
            else {
                cerr << "ОШИБКА: Не указан пароль после -p" << endl;
                PrintHelp();
                return 1;
            }
        }
        else {
            cerr << "ОШИБКА: Неизвестный параметр: " << argv[i] << endl;
            PrintHelp();
            return 1;
        }
    }
    // Проверка аргументов
    if (!has_mode) {
        cerr << "ОШИБКА: Не указан режим работы (-e или -d)" << endl;
        PrintHelp();
        return 1;
    }
    if (!has_in) {
        cerr << "ОШИБКА: Не указан входной файл (-i)" << endl;
        PrintHelp();
        return 1;
    }
    if (!has_out) {
        cerr << "ОШИБКА: Не указан выходной файл (-o)" << endl;
        PrintHelp();
        return 1;
    }
    // Запрос пароля если не указан
    if (pass.empty()) {
        cout << "          ВВОД ПАРОЛЯ ДЛЯ " << (mode == "encrypt" ? "ШИФРОВАНИЯ" : "ДЕШИФРОВАНИЯ") << "          \n";
        pass = GetPassword();
        if (pass.empty()) {
            cerr << "ОШИБКА: Пароль не может быть пустым" << endl;
            return 1;
        }
    }
    bool result = (mode == "encrypt") ? 
        Encrypt(in_file, out_file, pass) : 
        Decrypt(in_file, out_file, pass);
    return result ? 0 : 1;
}