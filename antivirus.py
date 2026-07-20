import os
import hashlib
import tkinter as tk
from tkinter import filedialog, messagebox, ttk
import requests

CLE_VIRUSTOTAL = "***************************************************************"

class ApplicationSecurite:
    def __init__(self, fenetre):
        self.fenetre = fenetre
        self.fenetre.title("Mon Assistant Sécurité")
        self.fenetre.geometry("750x600")
        self.fenetre.configure(bg="#f8f9fa")

        style = ttk.Style()
        style.theme_use("clam")
        
        style.configure("TNotebook", background="#f8f9fa", borderwidth=0)
        style.configure("TNotebook.Tab", font=("Segoe UI", 10), padding=[15, 8], background="#e9ecef")
        style.map("TNotebook.Tab", background=[("selected", "#212529")], foreground=[("selected", "#ffffff")])
        
        style.configure("TButton", font=("Segoe UI", 9, "bold"), background="#212529", foreground="#ffffff", padding=8)
        style.map("TButton", background=[("active", "#343a40")])
        
        style.configure("TLabel", font=("Segoe UI", 10), background="#ffffff")
        style.configure("Header.TLabel", font=("Segoe UI", 14, "bold"), background="#f8f9fa", foreground="#212529")
        
        self.creer_interface()

    def creer_interface(self):
        titre = ttk.Label(self.fenetre, text="Outils de Nettoyage & Analyse", style="Header.TLabel")
        titre.pack(pady=20)

        onglets = ttk.Notebook(self.fenetre)
        onglets.pack(expand=True, fill="both", padx=20, pady=10)

        onglet_nettoyeur = ttk.Frame(onglets, style="TNotebook")
        onglet_antivirus = ttk.Frame(onglets, style="TNotebook")

        onglets.add(onglet_nettoyeur, text=" Nettoyer les fichiers vides ")
        onglets.add(onglet_antivirus, text=" Analyser un fichier (Antivirus) ")

        self.preparer_onglet_nettoyeur(onglet_nettoyeur)
        self.preparer_onglet_antivirus(onglet_antivirus)

    def preparer_onglet_nettoyeur(self, cadre):
        cadre_interne = tk.Frame(cadre, bg="#ffffff", bd=1, relief="solid", padx=15, pady=15)
        cadre_interne.pack(expand=True, fill="both", padx=10, pady=10)

        selecteur = tk.Frame(cadre_interne, bg="#ffffff")
        selecteur.pack(fill="x", pady=(0, 15))

        self.chemin_dossier = ttk.Label(selecteur, text="Aucun dossier choisi...", foreground="#6c757d")
        self.chemin_dossier.pack(side="left", padx=5, expand=True, fill="x")

        bouton_choisir = ttk.Button(selecteur, text="Choisir un dossier", command=self.choisir_dossier)
        bouton_choisir.pack(side="right", padx=5)

        tk.Label(cadre_interne, text="Fichiers trouvés :", font=("Segoe UI", 10, "bold"), bg="#ffffff", fg="#495057").pack(anchor="w")

        cadre_liste = tk.Frame(cadre_interne, bg="#ffffff")
        cadre_liste.pack(expand=True, fill="both", pady=5)

        self.liste_fichiers = tk.Listbox(
            cadre_liste, 
            selectmode=tk.MULTIPLE, 
            bd=1, 
            relief="solid", 
            font=("Consolas", 9), 
            bg="#f8f9fa", 
            fg="#212529",
            highlightthickness=0
        )
        self.liste_fichiers.pack(side="left", expand=True, fill="both")

        deffilement = ttk.Scrollbar(cadre_liste, orient="vertical", command=self.liste_fichiers.yview)
        deffilement.pack(side="right", fill="y")
        self.liste_fichiers.config(yscrollcommand=deffilement.set)

        boutons_action = tk.Frame(cadre_interne, bg="#ffffff")
        boutons_action.pack(fill="x", pady=(15, 0))

        self.bouton_rechercher = ttk.Button(boutons_action, text="Lancer la recherche", state="disabled", command=self.analyser_dossier)
        self.bouton_rechercher.pack(side="left", padx=5)

        self.bouton_supprimer = ttk.Button(boutons_action, text="Supprimer la sélection", state="disabled", command=self.supprimer_fichiers)
        self.bouton_supprimer.pack(side="right", padx=5)

    def choisir_dossier(self):
        choix = filedialog.askdirectory()
        if choix:
            self.chemin_dossier.config(text=choix, foreground="#212529")
            self.bouton_rechercher.config(state="normal")
            self.liste_fichiers.delete(0, tk.END)
            self.bouton_supprimer.config(state="disabled")

    def analyser_dossier(self):
        cible = self.chemin_dossier.cget("text")
        self.liste_fichiers.delete(0, tk.END)
        trouves = []

        if not os.path.exists(cible):
            messagebox.showerror("Erreur", "Le dossier indiqué n'existe pas.")
            return

        try:
            for racine, _, fichiers in os.walk(cible):
                for fichier in fichiers:
                    lien_complet = os.path.join(racine, fichier)
                    try:
                        if os.path.getsize(lien_complet) == 0:
                            trouves.append(lien_complet)
                    except OSError:
                        continue
        except Exception as erreur:
            messagebox.showerror("Erreur de lecture", f"Impossible d'accéder au dossier : {str(erreur)}")
            return

        if not trouves:
            messagebox.showinfo("Résultat", "Aucun fichier vide trouvé.")
            self.bouton_supprimer.config(state="disabled")
        else:
            for element in trouves:
                self.liste_fichiers.insert(tk.END, element)
            self.bouton_supprimer.config(state="normal")

    def supprimer_fichiers(self):
        indices_choisis = self.liste_fichiers.curselection()
        
        if not indices_choisis:
            confirmation = messagebox.askyesno("Confirmation", "Voulez-vous vider tous les fichiers de la liste ?")
            if confirmation:
                fichiers_a_retirer = list(self.liste_fichiers.get(0, tk.END))
            else:
                return
        else:
            fichiers_a_retirer = [self.liste_fichiers.get(i) for i in indices_choisis]

        reussis = 0
        echecs = []

        for fichier in fichiers_a_retirer:
            try:
                os.remove(fichier)
                reussis += 1
            except Exception as erreur:
                echecs.append(f"{os.path.basename(fichier)} : {str(erreur)}")

        self.analyser_dossier()

        if echecs:
            details_erreur = "\n".join(echecs[:5])
            if len(echecs) > 5:
                details_erreur += "\n... et d'autres encore."
            messagebox.showwarning("Attention", f"{reussis} fichiers supprimés.\n\nErreurs :\n{details_erreur}")
        else:
            messagebox.showinfo("Succès", f"Opération terminée. {reussis} fichiers supprimés.")

    def preparer_onglet_antivirus(self, cadre):
        cadre_interne = tk.Frame(cadre, bg="#ffffff", bd=1, relief="solid", padx=15, pady=15)
        cadre_interne.pack(expand=True, fill="both", padx=10, pady=10)

        selecteur = tk.Frame(cadre_interne, bg="#ffffff")
        selecteur.pack(fill="x", pady=(0, 15))

        self.chemin_analyse = ttk.Label(selecteur, text="Aucun fichier prêt pour analyse...", foreground="#6c757d")
        self.chemin_analyse.pack(side="left", padx=5, expand=True, fill="x")

        bouton_fichier = ttk.Button(selecteur, text="Choisir un fichier", command=self.choisir_fichier)
        bouton_fichier.pack(side="right", padx=5)

        cadre_rapport = tk.LabelFrame(cadre_interne, text=" Rapport de sécurité ", bg="#ffffff", fg="#212529", font=("Segoe UI", 10, "bold"), padx=10, pady=10, bd=1, relief="solid")
        cadre_rapport.pack(expand=True, fill="both", pady=5)

        self.label_statut = ttk.Label(cadre_rapport, text="En attente", font=("Segoe UI", 10, "bold"), foreground="#495057")
        self.label_statut.pack(anchor="w", pady=(0, 10))

        self.zone_texte = tk.Text(
            cadre_rapport, 
            height=10, 
            bg="#f8f9fa", 
            fg="#212529", 
            font=("Consolas", 9), 
            bd=0, 
            state="disabled", 
            wrap="word"
        )
        self.zone_texte.pack(expand=True, fill="both")

        self.bouton_analyser = ttk.Button(cadre_interne, text="Démarrer l'analyse", state="disabled", command=self.envoyer_analyse)
        self.bouton_analyser.pack(pady=(15, 0))

    def choisir_fichier(self):
        choix = filedialog.askopenfilename()
        if choix:
            self.chemin_analyse.config(text=choix, foreground="#212529")
            self.bouton_analyser.config(state="normal")
            self.label_statut.config(text="Fichier prêt", foreground="#495057")
            self.ecrire_rapport("")

    def generer_empreinte(self, chemin):
        generateur = hashlib.sha256()
        try:
            with open(chemin, "rb") as f:
                for bloc in iter(lambda: f.read(4096), b""):
                    generateur.update(bloc)
            return generateur.hexdigest()
        except Exception as erreur:
            raise IOError(f"Erreur d'empreinte numérique : {str(erreur)}")

    def ecrire_rapport(self, message):
        self.zone_texte.config(state="normal")
        self.zone_texte.delete("1.0", tk.END)
        self.zone_texte.insert(tk.END, message)
        self.zone_texte.config(state="disabled")

    def envoyer_analyse(self):
        cible = self.chemin_analyse.cget("text")
        
        if not os.path.exists(cible):
            messagebox.showerror("Erreur", "Le fichier est introuvable.")
            return

        if CLE_VIRUSTOTAL == "VOTRE_CLE_API_ICI" or not CLE_VIRUSTOTAL:
            messagebox.showerror("Configuration", "Veuillez entrer une clé API VirusTotal valide.")
            return

        self.label_statut.config(text="Création de l'empreinte SHA-256...", foreground="#0d6efd")
        self.fenetre.update_idletasks()

        try:
            empreinte = self.generer_empreinte(cible)
        except Exception as erreur:
            messagebox.showerror("Erreur", str(erreur))
            self.label_statut.config(text="Échec de l'analyse", foreground="#dc3545")
            return

        self.label_statut.config(text="Connexion à VirusTotal...", foreground="#0d6efd")
        self.fenetre.update_idletasks()

        lien_api = f"https://www.virustotal.com/api/v3/files/{empreinte}"
        entetes = {
            "accept": "application/json",
            "x-apikey": CLE_VIRUSTOTAL
        }

        try:
            requete = requests.get(lien_api, headers=entetes)
            
            if requete.status_code == 200:
                reponse = requete.json()
                statistiques = reponse["data"]["attributes"]["last_analysis_stats"]
                
                menaces = statistiques.get("malicious", 0)
                suspects = statistiques.get("suspicious", 0)
                propres = statistiques.get("harmless", 0)
                inconnus = statistiques.get("undetected", 0)

                rapport_final = (
                    f"Fichier analysé : {os.path.basename(cible)}\n"
                    f"Empreinte SHA-256 : {empreinte}\n\n"
                    f"--- BILAN DE SECURITE ---\n"
                    f"🔴 Signalés dangereux : {menaces}\n"
                    f"🟡 Douteux/Suspects : {suspects}\n"
                    f"🟢 Vérifiés sains : {propres}\n"
                    f"⚪ Non détectés : {inconnus}\n"
                )
                
                self.ecrire_rapport(rapport_final)

                if menaces > 0:
                    self.label_statut.config(text="ATTENTION : Fichier dangereux détecté !", foreground="#dc3545")
                else:
                    self.label_statut.config(text="Fichier sain", foreground="#198754")

            elif requete.status_code == 404:
                self.label_statut.config(text="Inconnu", foreground="#fd7e14")
                self.ecrire_rapport(
                    f"Fichier : {os.path.basename(cible)}\n"
                    f"SHA-256 : {empreinte}\n\n"
                    "Ce fichier n'est pas encore enregistré dans la base de données de VirusTotal."
                )
            elif requete.status_code == 401:
                messagebox.showerror("Erreur", "Clé API invalide.")
                self.label_statut.config(text="Erreur clé", foreground="#dc3545")
            else:
                messagebox.showerror("Erreur API", f"Problème réseau. Code d'erreur : {requete.status_code}")
                self.label_statut.config(text="Erreur", foreground="#dc3545")

        except requests.exceptions.RequestException as erreur:
            messagebox.showerror("Réseau", f"Impossible de joindre le serveur. Détails : {str(erreur)}")
            self.label_statut.config(text="Erreur de connexion", foreground="#dc3545")


if __name__ == "__main__":
    fenetre = tk.Tk()
    app = ApplicationSecurite(fenetre)
    fenetre.mainloop()
