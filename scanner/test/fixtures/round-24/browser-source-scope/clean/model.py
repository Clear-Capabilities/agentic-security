class Selector:
    def __init__(self, name):
        self.name = name

    def describe(self):
        name = self.name
        print(f'    {name}: True')
