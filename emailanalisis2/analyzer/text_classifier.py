import os
import glob
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.naive_bayes import MultinomialNB
import joblib
import kagglehub

MODEL_PATH = "analyzer/model_nb.pkl"
VEC_PATH = "analyzer/vectorizer.pkl"

def get_datasets_paths():
    print("Mengecek Dataset 1 (Inggris) di Cache lokal...")
    path_en = kagglehub.dataset_download("naserabdullahalam/phishing-email-dataset")
    print("Mengecek Dataset 2 (Indonesia) di Cache lokal...")
    path_id = kagglehub.dataset_download("gevabriel/indonesian-email-spam")
    
    csv_en = glob.glob(os.path.join(path_en, "*.csv"))
    csv_id = glob.glob(os.path.join(path_id, "*.csv"))
    return csv_en[0], csv_id[0]

def load_and_merge_datasets(csv_en, csv_id):
    df_en = pd.read_csv(csv_en)
    if 'Email Text' in df_en.columns and 'Email Type' in df_en.columns:
        df_en = df_en[['Email Text', 'Email Type']].rename(columns={'Email Text': 'text', 'Email Type': 'label'})
        df_en['label'] = df_en['label'].apply(lambda x: 1 if 'Phishing' in str(x) else 0)
    else:
        df_en = pd.DataFrame({'text': df_en.iloc[:, 0], 'label': df_en.iloc[:, 1]})
        df_en['label'] = df_en['label'].apply(lambda x: 1 if str(x).lower() not in ['0', 'safe'] else 0)

    df_id = pd.read_csv(csv_id)
    if 'Email' in df_id.columns and 'Label' in df_id.columns:
        df_id = df_id[['Email', 'Label']].rename(columns={'Email': 'text', 'Label': 'label'})
    else:
        df_id = pd.DataFrame({'text': df_id.iloc[:, 0], 'label': df_id.iloc[:, 1]})
        
    df_id['label'] = df_id['label'].apply(lambda x: 1 if str(x).strip() == '1' else 0)

    df_en = df_en.dropna(subset=['text', 'label'])
    df_id = df_id.dropna(subset=['text', 'label'])

    df_combined = pd.concat([df_en, df_id], ignore_index=True)
    return df_combined.sample(frac=1).reset_index(drop=True)

def train_and_save_model():
    try:
        csv_en, csv_id = get_datasets_paths()
        df = load_and_merge_datasets(csv_en, csv_id)
        X = df['text'].astype(str)
        y = df['label']
    except Exception as e:
        print(f"Gagal memproses dataset: {e}")
        return None, None

    print(f"Total data pelatihan: {len(df)} email. Mengekstraksi fitur teks...")
    vectorizer = TfidfVectorizer(stop_words='english', max_features=7500) 
    X_tfidf = vectorizer.fit_transform(X)

    print("Melatih model Naive Bayes Bilingual...")
    nb_model = MultinomialNB()
    nb_model.fit(X_tfidf, y)

    os.makedirs("analyzer", exist_ok=True)
    joblib.dump(nb_model, MODEL_PATH)
    joblib.dump(vectorizer, VEC_PATH)
    print("Model AI Bilingual berhasil dilatih dan disimpan permanen!")
    return nb_model, vectorizer

def predict_text_phishing(text: str) -> float:
    if not text or not str(text).strip():
        return 0.0

    if os.path.exists(MODEL_PATH) and os.path.exists(VEC_PATH):
        nb_model = joblib.load(MODEL_PATH)
        vectorizer = joblib.load(VEC_PATH)
    else:
        nb_model, vectorizer = train_and_save_model()

    if not nb_model:
        return 0.0 

    X_input = vectorizer.transform([str(text)])
    probability = nb_model.predict_proba(X_input)[0][1] 
    return float(probability)