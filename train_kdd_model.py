# File: train_kdd_model.py
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.preprocessing import LabelEncoder
import joblib

print("Đang tải và huấn luyện mô hình từ NSL-KDD...")

# Tải dữ liệu
url = "https://github.com/defcom17/NSL_KDD/raw/master/KDDTrain%2B.txt"
columns = [
    'duration','protocol_type','service','flag','src_bytes','dst_bytes','land','wrong_fragment','urgent','hot',
    'num_failed_logins','logged_in','num_compromised','root_shell','su_attempted','num_root','num_file_creations',
    'num_shells','num_access_files','num_outbound_cmds','is_host_login','is_guest_login','count','srv_count',
    'serror_rate','srv_serror_rate','rerror_rate','srv_rerror_rate','same_srv_rate','diff_srv_rate',
    'srv_diff_host_rate','dst_host_count','dst_host_srv_count','dst_host_same_srv_rate','dst_host_diff_srv_rate',
    'dst_host_same_src_port_rate','dst_host_srv_diff_host_rate','dst_host_serror_rate','dst_host_srv_serror_rate',
    'dst_host_rerror_rate','dst_host_srv_rerror_rate','label','difficulty'
]

df = pd.read_csv(url, names=columns, header=None)
df['label'] = df['label'].apply(lambda x: 0 if x == 'normal' else 1)
df = df.drop('difficulty', axis=1)

# Mã hóa categorical
encoders = {}
for col in ['protocol_type', 'service', 'flag']:
    le = LabelEncoder()
    df[col] = le.fit_transform(df[col])
    encoders[col] = le

X = df.drop('label', axis=1)
y = df['label']

# Huấn luyện
model = RandomForestClassifier(n_estimators=100, random_state=42, n_jobs=-1)
model.fit(X, y)

# Lưu
joblib.dump(model, "kdd_model.pkl")
joblib.dump(encoders, "encoders.pkl")

print("HOÀN TẤT! ĐÃ LƯU: kdd_model.pkl + encoders.pkl")
