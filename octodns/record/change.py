
from ..equality import EqualityTupleMixin


class Change(EqualityTupleMixin):
    def __init__(self, existing, new):
        self.existing = existing
        self.new = new

    @property
    def record(self):
        pass



class Create(Change):
    CLASS_ORDERING = 1

    def __init__(self, new):
        super().__init__(None, new)


    def __repr__(self, leader=''):
        source = self.new.source.id if self.new.source else ''
        return f'Create {self.new} ({source})'


class Update(Change):
    CLASS_ORDERING = 2


    def __repr__(self, leader=''):
        source = self.new.source.id if self.new.source else ''
        return f'Update\n{leader}    {self.existing} ->\n{leader}    {self.new} ({source})'


class Delete(Change):
    CLASS_ORDERING = 0

    def __init__(self, existing):
        super().__init__(existing, None)


    def __repr__(self, leader=''):
        return f'Delete {self.existing}'
