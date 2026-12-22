Logger:
Applications pour multiplateforme permettant de
voir les appels, fonctions et fichier so,dll
seulement au lancement et fermeture de l'exécutable. 
Que se soit pour linux ou Windows 
Une version java est déjà disponible si vous 
utiliser MacOs ou autre type de système compatible avec java.

Utilisation :
Exemple Windows sous cmd
logger.exe -exep D:Logiciel\exemple.exe -bd (bd est optionnel)

Exemple Linux sous terminal :
logger -exep /home/user/download/exemple -bd (bd est optionnel)

Exemple java sous n'importe quel terminal ou command prompt :
java LoggerApp -exep D:\Logiciel\exemple.exe 
-bd (bd est optionnel)
java LoggerApp -exep /home/user/exemple -bd
(bd est optionnel) 
ou utiliser le jar avec les même Options 

Commande :
-exep (Executable Path) : chemin vers l'exécutable 

-bd (binaire détail) : plus de détails sur l'exécutable 

Compatibilité :
-64bits
-Windows et linux 
-Java 25 (Multiplateforme)

Depandace :
Aucun

A vénir :
-Version build en python 
-Version 32 bits du build
-Ajout de live logger (capture chaque fonctions, Appel ou fichier de l'exe pendant qu'elle est en processus)

Code source ouvert :
Vous pouvez modifier ajouter des fonctions et même créé une build pour Macos ou pour les 32bits
A compiler avec ou mingw-w64 ou la version linux de gcc ou java pour compiler :
Mingw-w64 : Windows 
gcc logger_win.c -o logger.exe -O2 -Wall
gcc linux : Linux 
gcc logger_linux.c -o logger -O2 -Wall
Java :
javac LoggerApp.java

Created by Lucalis
