from modules import run

if __name__ == "__main__":
    for finding in run("http://127.0.0.1:5000"):
        print(finding)
