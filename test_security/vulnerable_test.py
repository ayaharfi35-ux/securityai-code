import subprocess

def execute_command(user_input):
    subprocess.call(user_input, shell=True)

execute_command("echo Hello World")