import pandas as pd
import numpy as np
import time
import joblib
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import LabelEncoder, StandardScaler
from sklearn.ensemble import RandomForestClassifier
from sklearn.tree import DecisionTreeClassifier
from sklearn.naive_bayes import GaussianNB
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score
from xgboost import XGBClassifier
from rich.console import Console
from rich.table import Table

console = Console()

# 1. Download and format the NSL-KDD Dataset
def load_and_preprocess_data():
    console.print("[bold yellow][*] Downloading NSL-KDD Network Traffic Dataset...[/bold yellow]")
    url = "https://raw.githubusercontent.com/defcom17/NSL_KDD/master/KDDTrain%2B.txt"
    
    # NSL-KDD doesn't have headers in the CSV, so we define the critical ones
    columns = (['duration','protocol_type','service','flag','src_bytes','dst_bytes',
                'land','wrong_fragment','urgent','hot','num_failed_logins',
                'logged_in','num_compromised','root_shell','su_attempted',
                'num_root','num_file_creations','num_shells','num_access_files',
                'num_outbound_cmds','is_host_login','is_guest_login','count',
                'srv_count','serror_rate','srv_serror_rate','rerror_rate',
                'srv_rerror_rate','same_srv_rate','diff_srv_rate','srv_diff_host_rate',
                'dst_host_count','dst_host_srv_count','dst_host_same_srv_rate',
                'dst_host_diff_srv_rate','dst_host_same_src_port_rate',
                'dst_host_srv_diff_host_rate','dst_host_serror_rate',
                'dst_host_srv_serror_rate','dst_host_rerror_rate',
                'dst_host_srv_rerror_rate','attack','level'])
    
    df = pd.read_csv(url, header=None, names=columns)
    
    # Label: 'normal' becomes 0, any attack becomes 1
    df['label'] = df['attack'].apply(lambda x: 0 if x == 'normal' else 1)
    df.drop(['attack', 'level'], axis=1, inplace=True)
    
    console.print("[bold yellow][*] Preprocessing categorical features...[/bold yellow]")
    # Convert text features (TCP, UDP, HTTP, etc.) to numbers
    categorical_cols = ['protocol_type', 'service', 'flag']
    for col in categorical_cols:
        le = LabelEncoder()
        df[col] = le.fit_transform(df[col])
        
    X = df.drop('label', axis=1)
    y = df['label']
    
    # Scale the features so large byte counts don't skew the models
    scaler = StandardScaler()
    X_scaled = scaler.fit_transform(X)
    
    return train_test_split(X_scaled, y, test_size=0.3, random_state=42)

# 2. The Gladiator Pit
def evaluate_models(X_train, X_test, y_train, y_test):
    models = {
        "Random Forest": RandomForestClassifier(n_estimators=50, random_state=42),
        "XGBoost": XGBClassifier(use_label_encoder=False, eval_metric='logloss'),
        "Decision Tree": DecisionTreeClassifier(random_state=42),
        "Naive Bayes": GaussianNB()
    }
    
    table = Table(title="🛡️ AI Model Evaluation Arena (Network Intrusion Detection)")
    table.add_column("Algorithm", style="cyan", no_wrap=True)
    table.add_column("Accuracy", justify="right", style="green")
    table.add_column("Precision", justify="right", style="green")
    table.add_column("Recall", justify="right", style="green")
    table.add_column("F1-Score", justify="right", style="green")
    table.add_column("Train Time (s)", justify="right", style="yellow")

    console.print("\n[bold cyan][*] Training Models... (This may take a minute)[/bold cyan]")
    
    for name, model in models.items():
        start_time = time.time()
        model.fit(X_train, y_train)
        train_time = round(time.time() - start_time, 2)
        
        y_pred = model.predict(X_test)
        
        acc = f"{accuracy_score(y_test, y_pred) * 100:.2f}%"
        prec = f"{precision_score(y_test, y_pred) * 100:.2f}%"
        rec = f"{recall_score(y_test, y_pred) * 100:.2f}%"
        f1 = f"{f1_score(y_test, y_pred) * 100:.2f}%"
        
        table.add_row(name, acc, prec, rec, f1, str(train_time))
        
    console.print(table)

def export_champion(X, y):
    console.print("\n[bold yellow][*] Training Champion Model (XGBoost) on full dataset...[/bold yellow]")
    
    # Train the final model
    champion = XGBClassifier(eval_metric='logloss')
    champion.fit(X, y)
    
    # Save the model to disk
    joblib.dump(champion, 'xgboost_ids_model.pkl')
    console.print("[bold green][+] Champion Model exported successfully as 'xgboost_ids_model.pkl'![/bold green]")

if __name__ == "__main__":
    X_train, X_test, y_train, y_test = load_and_preprocess_data()
    
    # Run the gladiator pit to see the table
    evaluate_models(X_train, X_test, y_train, y_test)
    
    # Re-combine training and testing data to train the final model on everything
    X_full = np.concatenate((X_train, X_test))
    y_full = np.concatenate((y_train, y_test))
    
    export_champion(X_full, y_full)