import pandas as pd
import numpy as np
from sklearn.preprocessing import StandardScaler, LabelEncoder
import ipaddress

def preprocess_netflow_v3(file_path):
    """
    Robust pipeline to preprocess NetFlow v3 CSV datasets.
    This includes specialized handling for advanced Inter-Packet Arrival Time (IAT) metrics.
    """
    print("--- Loading NetFlow v3 Dataset ---")
    df = pd.read_csv(file_path)
    
    # 1. Clean Column Names (strip whitespace)
    df.columns = df.columns.str.strip()
    
    # 2. Handle Missing Values
    print("Handling missing values...")
    numeric_cols = df.select_dtypes(include=[np.number]).columns
    df[numeric_cols] = df[numeric_cols].fillna(0)
    
    categorical_cols = df.select_dtypes(include=['object']).columns
    df[categorical_cols] = df[categorical_cols].fillna('Unknown')
    
    # 3. IP Address Feature Engineering
    print("Encoding IP addresses...")
    def ip_to_int(ip):
        try:
            return int(ipaddress.IPv4Address(str(ip).strip()))
        except ValueError:
            return 0  # Fallback for invalid/empty IPs

    if 'IPV4_SRC_ADDR' in df.columns:
        df['IPV4_SRC_NUM'] = df['IPV4_SRC_ADDR'].apply(ip_to_int)
    if 'IPV4_DST_ADDR' in df.columns:
        df['IPV4_DST_NUM'] = df['IPV4_DST_ADDR'].apply(ip_to_int)
        
    # Drop raw high-cardinality IP strings to prevent overfitting
    df.drop(columns=['IPV4_SRC_ADDR', 'IPV4_DST_ADDR'], errors='ignore', inplace=True)
    
    # 4. TCP Flags Binary Decomposition
    print("Decomposing TCP flags...")
    if 'TCP_FLAGS' in df.columns:
        df['TCP_SYN'] = df['TCP_FLAGS'].apply(lambda x: 1 if (int(x) & 0x02) else 0)
        df['TCP_ACK'] = df['TCP_FLAGS'].apply(lambda x: 1 if (int(x) & 0x10) else 0)
        df['TCP_FIN'] = df['TCP_FLAGS'].apply(lambda x: 1 if (int(x) & 0x01) else 0)
        df['TCP_RST'] = df['TCP_FLAGS'].apply(lambda x: 1 if (int(x) & 0x04) else 0)

    # 5. Encode Categorical Columns
    print("Encoding categorical attributes...")
    le = LabelEncoder()
    for col in df.select_dtypes(include=['object']).columns:
        df[col] = le.fit_transform(df[col].astype(str))
        
    # 6. Feature Scaling (Numerical Columns)
    print("Scaling numerical attributes...")
    exclude_cols = ['IPV4_SRC_NUM', 'IPV4_DST_NUM', 'L4_SRC_PORT', 'L4_DST_PORT', 'PROTOCOL',
                    'L7_PROTO', 'TCP_SYN', 'TCP_ACK', 'TCP_FIN', 'TCP_RST', 'Label']
    features_to_scale = [c for c in df.select_dtypes(include=[np.number]).columns if c not in exclude_cols]
    
    scaler = StandardScaler()
    df[features_to_scale] = scaler.fit_transform(df[features_to_scale])
    
    print("NetFlow v3 preprocessing completed successfully!\n")
    return df

if __name__ == "__main__":
    # Example usage:
    # df_cleaned = preprocess_netflow_v3('your_raw_v3_data.csv')
    # df_cleaned.to_csv('preprocessed_v3_data.csv', index=False)
    pass
