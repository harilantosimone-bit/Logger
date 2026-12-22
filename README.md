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
-32bits et 64bits
-Windows et linux 
-Java 25 (Multiplateforme)

A vénir :
-Version build en python 
-Ajout de live logger (capture chaque fonctions, Appel ou fichier de l'exe pendant qu'elle est en processus)

Created by Lucalis
